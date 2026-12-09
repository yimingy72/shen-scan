package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

const (
	maxAttemptBodyBytes      = 64 << 10
	maxTotalAttemptBodyBytes = 256 << 10
	maxAttemptRequestRaw     = 32 << 10
	maxAttemptHeaderRaw      = 32 << 10
)

var webCapabilityTimeout = 12 * time.Second

func webProbeBinary() (string, bool) {
	value := strings.TrimSpace(os.Getenv("WEB_PROBE_BINARY"))
	if value == "disabled" {
		return "", false
	}
	if value == "" {
		value = "web-probe-worker"
	}
	binary, err := exec.LookPath(value)
	if err != nil {
		return value, os.Getenv("WEB_PROBE_BINARY") != ""
	}
	return binary, true
}

func (a *Agent) runWebProbe(ctx context.Context, task Task, payload httpPayload, binary string, emit func(Observation) error) error {
	if payload.WebExecutionProfile == webevidence.FullProfile {
		return a.runWebFull(ctx, task, payload, binary, emit)
	}
	if payload.WebEnrichmentProfile != "" && payload.WebEnrichmentProfile != webevidence.EnrichmentProfile {
		return &TaskError{Reason: "unsupported web enrichment profile", Retryable: false}
	}
	if payload.FingerprintBundle == "" {
		if payload.FingerprintBundleSchema != "" {
			return &TaskError{Reason: "external fingerprint schema requires an assigned bundle", Retryable: false}
		}
		payload.FingerprintBundle = webevidence.FingerprintBundle
	}
	if payload.FingerprintBundleSchema != "" && !supportedFingerprintSchema(payload.FingerprintBundleSchema) {
		return &TaskError{Reason: "unsupported fingerprint bundle schema", Retryable: false}
	}
	if payload.FingerprintBundleSchema == "" && payload.FingerprintBundle != fb.EmbeddedBundle && payload.FingerprintBundle != fb.LegacyEmbeddedBundle {
		return &TaskError{Reason: "external fingerprint bundle requires schema capability", Retryable: false}
	}
	cff, cached := a.ruleSets.cff(payload.RulesRef)
	if !cached {
		var err error
		cff, err = buildHTTPXCFF(payload.Rules)
		if err != nil {
			return &TaskError{Reason: err.Error()}
		}
	}
	return runEndpointsWithLimit(ctx, payload.Endpoints, a.endpointSlots, 2, func(ctx context.Context, ep Endpoint) Observation {
		select {
		case a.httpxSlots <- struct{}{}:
			defer func() { <-a.httpxSlots }()
		case <-ctx.Done():
			return webFailure(ep, context.Cause(ctx))
		}
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		raw, err := endpointURL(ep)
		if err != nil {
			return webFailure(ep, err)
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return webFailure(ep, err)
		}
		targets, err := prepareHTTPXTargets(ctx, a, []Endpoint{ep})
		if err != nil {
			return webFailure(ep, err)
		}
		raw = targets[0].url.String()
		parsed = targets[0].url
		ip, err := a.httpDialHost(ctx, parsed.Hostname(), urlPort(parsed), ep.IP, parsed.Hostname())
		if err != nil {
			return webFailure(ep, err)
		}
		release, err := a.acquireHelperHTTPTarget(ctx, ip)
		if err != nil {
			return webFailure(ep, err)
		}
		defer release()
		itemID, err := RandomID()
		if err != nil {
			return webFailure(ep, err)
		}
		input := webevidence.ProbeRequest{EnrichmentProfile: payload.WebEnrichmentProfile, ID: itemID, Protocol: webevidence.Protocol, URL: raw, ConnectIP: ip, AlternateScheme: ep.URL == "", TimeoutMillis: int(minDuration(boundedTimeout(payload.TimeoutSeconds, 8*time.Second), 8*time.Second) / time.Millisecond), EntryTimeoutMillis: 90000, CFF: cff, CFFSHA256: webevidence.SHA256(cff)}
		var entryBudget *webEntryBudget
		var admissionLimit *webAdmissionLimit
		if payload.WebEnrichmentProfile != "" {
			input.MaxRequests = 8
			input.Step = "entry"
			input.EntryTimeoutMillis = entryMillis(ctx)
			entryBudget = &webEntryBudget{}
			admissionLimit = &webAdmissionLimit{entry: entryBudget}
		}
		closeAdmission, err := startWebFetch(ctx, &input, parsed, admissionLimit)
		if err != nil {
			return webFailure(ep, err)
		}
		defer closeAdmission()
		output, err := a.runWebHelper(ctx, binary, input)
		if closeErr := closeAdmission(); closeErr != nil {
			return webFailure(ep, closeErr)
		}
		if err != nil {
			return webFailure(ep, err)
		}
		var result webevidence.ProbeResult
		if err = json.Unmarshal(output, &result); err != nil {
			return webFailure(ep, fmt.Errorf("decode web helper: %w", err))
		}
		if err = validateWebProbeResult(input, result); err != nil {
			return webFailure(ep, err)
		}
		if entryBudget != nil {
			if entryBudget.count() > result.Requests {
				return webFailure(ep, fmt.Errorf("helper underreported admitted requests"))
			}
			entryBudget.consumeAtLeast(result.Requests)
		}

		obs := webProbeObservation(ep, result, payload.Rules)
		var actualMatch webevidence.MatchResult
		if result.Response.StatusCode > 0 && result.Response.Completeness == "full" {
			var resolve func(context.Context) (string, error)
			if supportedFingerprintSchema(payload.FingerprintBundleSchema) {
				resolve = func(ctx context.Context) (string, error) {
					return a.fingerprints.cache.get(ctx, a.client, a.workerID, a.cfg.SessionID, task, payload.FingerprintBundle)
				}
			}
			match, matchErr := a.matchHTTPBundle(ctx, webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: webevidence.SHA256([]byte(raw)) + "/" + result.Response.BodySHA256, ExpectedBundle: payload.FingerprintBundle, Response: result.Response, Icons: result.Icons}, payload.FingerprintBundleSchema, resolve)
			actualMatch = match
			if matchErr != nil {
				obs.Error = joinWebError(obs.Error, "passive fingerprint: "+matchErr.Error())
				obs.Outcome = "incomplete"
			} else {
				var additional []Technology
				for _, m := range match.Matches {
					additional = append(additional, Technology{Candidate: m.Candidate, CandidateReason: m.CandidateReason, Name: m.Name, Version: m.Version, RuleID: "fingers:" + m.Engine + ":" + m.Name, Evidence: string(m.Evidence)})
				}
				obs.Technologies = mergeTechnologies(obs.Technologies, additional)
			}
		}
		var supplements []webSupplement
		var supplementSummary *supplementPlan
		if entryBudget != nil {
			products := make([]string, 0, len(obs.Technologies))
			for _, technology := range obs.Technologies {
				products = append(products, technology.Name)
			}
			var added []Technology
			var plan supplementPlan
			supplements, added, plan = a.collectWebSupplements(ctx, binary, input, result, payload.Rules, products, entryBudget)
			supplementSummary = &plan
			obs.Technologies = mergeTechnologies(obs.Technologies, added)
		}
		// An assigned bundle is distinct from a matcher actually executed. Missing
		// or partial HTTP evidence does not pretend that fingerprinting ran.
		evidence := webEvidenceEnvelope{SupplementPlan: supplementSummary, Probe: compactProbe(result), Fingerprint: actualMatch, AssignedBundle: payload.FingerprintBundle, BundleSchema: payload.FingerprintBundleSchema, Supplements: supplements}
		if entryBudget != nil {
			evidence.RequestsBudgetUsed = entryBudget.count()
		}
		storeWebEvidence(&obs, &evidence, payload.WebEnrichmentProfile != "")
		enforceObservationBatchLimit(&obs, &evidence)
		return obs
	}, emit)
}
func joinWebError(old, next string) string {
	if old == "" {
		return next
	}
	return old + "; " + next
}
func webFailure(ep Endpoint, err error) Observation {
	return Observation{Kind: "http", WorkKey: ep.WorkKey, Target: endpointTarget(ep), IP: ep.IP, Port: ep.Port, URL: ep.URL, Engine: "web-probe-worker", Outcome: "error", Coverage: "incomplete", Error: err.Error()}
}
func compactInlineResponses(items []webevidence.Response, perLimit, totalLimit int) []webevidence.Response {
	if len(items) == 0 {
		return nil
	}
	out := make([]webevidence.Response, len(items))
	usedBody := 0
	for i, item := range items {
		item.RequestRaw, _ = truncateBytes([]byte(item.RequestRaw), maxAttemptRequestRaw)
		item.HeaderRaw, _ = truncateBytes([]byte(item.HeaderRaw), maxAttemptHeaderRaw)
		body := item.Body
		switch {
		case len(body) == 0:
			item.Body = nil
			if item.DecodedBytes > 0 || item.BodyStorage == "hash_only" {
				item.BodyStorage = "hash_only"
			} else {
				item.BodyStorage = "inline"
			}
		case totalLimit-usedBody <= 0:
			item.Body = nil
			item.BodyStorage = "hash_only"
		default:
			limit := min(perLimit, totalLimit-usedBody)
			kept, cut := truncateUTF8Bytes(body, limit)
			if len(kept) == 0 {
				item.Body = nil
				item.BodyStorage = "hash_only"
			} else {
				item.Body = append([]byte(nil), kept...)
				usedBody += len(kept)
				if cut || item.Completeness == "partial" || (item.DecodedBytes > 0 && len(kept) < item.DecodedBytes) {
					item.BodyStorage = "inline_truncated"
				} else {
					item.BodyStorage = "inline"
				}
			}
		}
		out[i] = item
	}
	return out
}

func compactProbe(result webevidence.ProbeResult) webevidence.ProbeResult {
	result.Attempts = compactInlineResponses(result.Attempts, maxAttemptBodyBytes, maxTotalAttemptBodyBytes)
	result.Icons = append([]webevidence.Response(nil), result.Icons...)
	// Primary response body is persisted in obs.ResponseRaw and obs.BodyExcerpt;
	// keep per-attempt bodies bounded and UTF-8 safe for packet inspection.
	result.Response.Body = nil
	result.Response.BodyStorage = "hash_only"
	for i := range result.Icons {
		result.Icons[i].Body = nil
		result.Icons[i].BodyStorage = "hash_only"
	}
	return result
}
func webProbeObservation(ep Endpoint, result webevidence.ProbeResult, rules []rulelib.Rule) Observation {
	response := result.Response
	obs := Observation{Kind: "http", WorkKey: ep.WorkKey, Target: endpointTarget(ep), URL: response.URL, IP: response.ConnectIP, StatusCode: response.StatusCode, Headers: response.Headers, Title: result.Title, Server: response.Headers.Get("Server"), Error: response.Error, Engine: result.Engine, ExecutionProfile: result.Profile, ContentSHA256: response.BodySHA256, Coverage: response.Completeness, Outcome: "identified", EvidenceProfile: "bounded-excerpt-v1"}
	parsed, _ := url.Parse(response.URL)
	if parsed != nil {
		obs.Protocol = parsed.Scheme
		obs.Port, _ = strconv.Atoi(urlPort(parsed))
	}
	obs.Title, _ = truncateBytes([]byte(obs.Title), 2048)
	if obs.Coverage == "full" {
		obs.Coverage = "complete"
	}
	var truncated bool
	obs.RequestRaw, obs.Truncated = truncateBytes([]byte(response.RequestRaw), maxRawRequest)
	obs.ResponseRaw, truncated = truncateBytes(normalizedWebResponse(response), maxWebRawResponse)
	obs.Truncated = obs.Truncated || truncated || response.Completeness != "full"
	obs.BodyExcerpt, _ = truncateBytes(response.Body, maxWebBodyExcerpt)
	obs.httpBody, obs.httpHeader = string(response.Body), response.HeaderRaw
	if response.Completeness == "full" {
		obs.Technologies = mergeTechnologies(httpxTechnologies(result.Technologies, rules), matchHTTPRules(nativeHTTPRules(rules), obs))
	}
	obs.httpBody, obs.httpHeader = "", ""
	if response.StatusCode == 0 {
		obs.Outcome = "no_response"
	} else if response.Completeness != "full" {
		obs.Outcome = "incomplete"
	}
	encoded, _ := json.Marshal(compactProbe(result))
	obs.Evidence = string(encoded)
	enforceObservationBatchLimit(&obs, nil)
	return obs
}

// Preserve the raw wire status line and headers verbatim whenever captured,
// then append the decoded readable body so Content-Encoding/Transfer-Encoding/
// Content-Length remain faithful to the observed server response.
func normalizedWebResponse(response webevidence.Response) []byte {
	if response.HeaderRaw != "" {
		var out bytes.Buffer
		out.Grow(len(response.HeaderRaw) + len(response.Body) + 4)
		out.WriteString(response.HeaderRaw)
		switch {
		case strings.HasSuffix(response.HeaderRaw, "\r\n\r\n"), strings.HasSuffix(response.HeaderRaw, "\n\n"):
		case strings.HasSuffix(response.HeaderRaw, "\r\n"):
			out.WriteString("\r\n")
		case strings.HasSuffix(response.HeaderRaw, "\n"):
			out.WriteString("\n")
		default:
			out.WriteString("\r\n\r\n")
		}
		out.Write(response.Body)
		return out.Bytes()
	}
	if response.StatusCode == 0 && len(response.Headers) == 0 && len(response.Body) == 0 {
		return nil
	}
	headers := response.Headers.Clone()
	if headers == nil {
		headers = http.Header{}
	}
	proto := response.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s %d %s\r\n", proto, response.StatusCode, http.StatusText(response.StatusCode))
	_ = headers.Write(&out)
	out.WriteString("\r\n")
	out.Write(response.Body)
	return out.Bytes()
}

// Capability-negotiated full probes share a bounded multiplexed process. Older
// helpers retain the sequential pool; both lanes retain actual-IP ownership.
func (a *Agent) runWebHelper(ctx context.Context, binary string, input webevidence.ProbeRequest) ([]byte, error) {
	end, err := a.helperHTTPExecutionProof(ctx, input.ConnectIP)
	if err != nil {
		return nil, err
	}
	closed := false
	defer func() { end(closed) }()
	if input.ExecutionProfile == webevidence.FullProfile && a.concurrentProbe(ctx, binary) {
		output, err := a.probeRPC.runRPC(ctx, binary, input, input.ID, a.resources)
		var result webevidence.ProbeResult
		if err == nil {
			err = json.Unmarshal(output, &result)
		}
		if err == nil && (result.ID != input.ID || result.Protocol != input.Protocol || result.CFFSHA256 != input.CFFSHA256) {
			err = errors.New("probe helper reply identity/digest mismatch")
		}
		// A failed HTTP transaction can still prove physical socket closure.
		// Keep the validated close certificate independent of the scan outcome;
		// otherwise every ordinary error pins the whole helper generation and
		// a subsequent ownership yield must drain unrelated running probes.
		closed = err == nil && result.SocketsClosed
		if err == nil && result.Error != "" {
			err = errors.New(result.Error)
		}
		return output, err
	}
	select {
	case process := <-a.webProbes:
		defer func() { a.webProbes <- process }()
		output, err := process.run(ctx, binary, input)
		var result webevidence.ProbeResult
		closed = err == nil && json.Unmarshal(output, &result) == nil && result.SocketsClosed
		return output, err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// Called after task cancellation and wg.Wait, when no process is borrowed.
func (a *Agent) stopWebProbes() {
	for i := 0; i < cap(a.webProbes); i++ {
		process := <-a.webProbes
		process.stop()
		a.webProbes <- process
	}
}

// Standalone IPC fixtures retain one helper; production uses the Agent pool.
// Failed/canceled items destroy their process before another item is dispatched.
var sharedWebProbe = webProbeProcess{slot: make(chan struct{}, 1)}

func runWebHelper(ctx context.Context, binary string, input []byte) ([]byte, error) {
	var request webevidence.ProbeRequest
	if err := json.Unmarshal(input, &request); err != nil {
		return nil, err
	}
	if request.ID == "" {
		id, err := RandomID()
		if err != nil {
			return nil, err
		}
		request.ID = id
	}
	return sharedWebProbe.run(ctx, binary, request)
}

type webProbeProcess struct {
	resources      *resourceSampler
	markReady      func()
	slot           chan struct{}
	cmd            *exec.Cmd
	stdin          io.WriteCloser
	scanner        *bufio.Scanner
	stderr         *stderrTail
	done           chan error
	enrichment     string
	optionsProfile string
	binary         string
	dir            string
}

func (p *webProbeProcess) run(ctx context.Context, binary string, request webevidence.ProbeRequest) ([]byte, error) {
	select {
	case p.slot <- struct{}{}:
		defer func() { <-p.slot }()
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	if p.cmd != nil && p.binary != binary {
		p.stop()
	}
	if p.cmd == nil {
		if err := p.start(ctx, binary); err != nil {
			return nil, err
		}
	}
	if request.WebScanOptions != nil && p.optionsProfile != webevidence.WebScanOptionsProfile {
		p.stop()
		return nil, fmt.Errorf("web helper cannot honor independent scan options")
	}
	if request.EnrichmentProfile != "" && p.enrichment != webevidence.EnrichmentProfile {
		p.stop()
		return nil, fmt.Errorf("web helper lacks exact enrichment capability")
	}
	type reply struct {
		data []byte
		err  error
	}
	done := make(chan reply, 1)
	stdin, scanner := p.stdin, p.scanner
	go func() {
		if err := json.NewEncoder(stdin).Encode(request); err != nil {
			done <- reply{err: err}
			return
		}
		if !scanner.Scan() {
			err := scanner.Err()
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			done <- reply{err: err}
			return
		}
		data := append([]byte(nil), scanner.Bytes()...)
		var result webevidence.ProbeResult
		err := json.Unmarshal(data, &result)
		if err == nil && (result.ID != request.ID || result.Protocol != webevidence.Protocol || result.CFFSHA256 != request.CFFSHA256) {
			err = fmt.Errorf("web helper reply identity/digest mismatch")
		}
		if err == nil && result.Error != "" {
			err = fmt.Errorf("web helper: %s", result.Error)
		}
		done <- reply{data, err}
	}()
	select {
	case <-ctx.Done():
		p.stop()
		<-done
		return nil, context.Cause(ctx)
	case reply := <-done:
		if reply.err != nil {
			detail := p.stderr.String()
			p.stop()
			return nil, fmt.Errorf("%w: %s", reply.err, strings.TrimSpace(detail))
		}
		p.markReady()
		return reply.data, nil
	}
}
func runHelperCapabilities(parent context.Context, path string, args ...string) ([]byte, error) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := webCapabilityTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if parent.Err() != nil {
			return nil, context.Cause(parent)
		}
		capCtx, capCancel := context.WithTimeout(parent, timeout)
		cmd := exec.CommandContext(capCtx, path, args...)
		setProcessGroup(cmd)
		cmd.Env = []string{"NO_COLOR=1"}
		stderr := &stderrTail{limit: 4096}
		cmd.Stderr = stderr
		var advertised cappedWebBuffer
		cmd.Stdout = &advertised
		err := cmd.Run()
		timedOut := errors.Is(capCtx.Err(), context.DeadlineExceeded)
		capCancel()
		if err == nil {
			if advertised.overflow {
				return nil, fmt.Errorf("capability response exceeds limit")
			}
			return advertised.Bytes(), nil
		}
		if timedOut {
			lastErr = fmt.Errorf("timed out after %s: %w", timeout, context.DeadlineExceeded)
			if attempt == 0 && parent.Err() == nil {
				continue
			}
			return nil, lastErr
		}
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("%w: %s", err, detail)
		}
		return nil, err
	}
	return nil, lastErr
}

func (p *webProbeProcess) start(ctx context.Context, binary string) (err error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		return err
	}
	rawCap, err := runHelperCapabilities(ctx, path, "--capabilities")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("web helper --capabilities timed out: %w", err)
		}
		return fmt.Errorf("web helper --capabilities failed: %w", err)
	}
	var contract struct {
		Enrichment     string `json:"enrichment_profile"`
		OptionsProfile string `json:"web_scan_options_profile"`
		NucleiProfile  string `json:"nuclei_fingerprint_profile"`
		Admission      string `json:"request_admission"`
		Stream         string `json:"stream_protocol"`
	}
	if json.Unmarshal(rawCap, &contract) != nil || contract.Admission != "loopback-v2" || contract.Stream != "jsonl-item-v1" {
		return fmt.Errorf("web helper lacks request admission/item isolation capability")
	}
	p.enrichment = contract.Enrichment
	p.optionsProfile = contract.OptionsProfile
	dir, err := os.MkdirTemp("", "shen-web-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	for _, name := range []string{"home", "config", "cache", "tmp"} {
		if err = os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return err
		}
	}
	cmd := exec.Command(path)
	setProcessGroup(cmd)
	cmd.Env, cmd.Dir = httpxEnvironment(dir), dir
	stderr := &stderrTail{limit: 32 << 10}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		stdin.Close()
		output.Close()
		return err
	}
	p.cmd, p.stdin, p.stderr, p.binary, p.dir = cmd, stdin, stderr, binary, dir
	p.scanner = bufio.NewScanner(output)
	p.scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	p.done = make(chan error, 1)
	releaseProcess := p.resources.trackTool(toolWebProbe, cmd.Process.Pid)
	p.markReady = p.resources.helperReadiness(cmd.Process.Pid)
	go func(done chan error) { err := cmd.Wait(); releaseProcess(); done <- err }(p.done)
	return nil
}
func (p *webProbeProcess) stop() {
	if p.cmd == nil {
		return
	}
	killProcessGroup(p.cmd.Process)
	p.stdin.Close()
	<-p.done
	os.RemoveAll(p.dir)
	p.cmd, p.stdin, p.scanner = nil, nil, nil
}

type cappedWebBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *cappedWebBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := webevidence.MaxMessage - b.Len()
	if len(p) > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

// Standalone fixtures retain one serialized engine. Agents have separate
// bounded active/passive lanes, each retaining only its assigned bundle.
var sharedFingerprints = fingerprintProcess{slot: make(chan struct{}, 1)}

type fingerprintProcess struct {
	resources      *resourceSampler
	markReady      func()
	slot           chan struct{}
	cmd            *exec.Cmd
	stdin          io.WriteCloser
	scanner        *bufio.Scanner
	stderr         *stderrTail
	done           chan error
	binary         string
	bundle         string
	schema         string
	cache          fingerprintBundleCache
	optionsProfile string
	optionsBinary  string
	nucleiProfile  string
	concurrent     bool
	rpcMu          sync.Mutex
	rpc            *fingerprintRPC
}

type fingerprintReply struct {
	result webevidence.MatchResult
	err    error
}

type fingerprintRPC struct {
	binary, bundle, schema string
	nucleiProfile          string
	stdin                  io.WriteCloser
	writeMu                sync.Mutex
	pending                map[string]chan fingerprintReply
	started                bool
}

func (p *fingerprintProcess) match(ctx context.Context, input webevidence.MatchRequest) (webevidence.MatchResult, error) {
	return p.matchBundle(ctx, input, "", nil)
}

func (p *fingerprintProcess) matchBundle(ctx context.Context, input webevidence.MatchRequest, schema string, resolve func(context.Context) (string, error)) (webevidence.MatchResult, error) {
	if schema != "" && (!supportedFingerprintSchema(schema) || resolve == nil || !fingerprintDigestPattern.MatchString(input.ExpectedBundle)) {
		return webevidence.MatchResult{}, fmt.Errorf("invalid external fingerprint matcher assignment")
	}
	if schema == "" && input.ExpectedBundle != "" && input.ExpectedBundle != fb.EmbeddedBundle && input.ExpectedBundle != fb.LegacyEmbeddedBundle {
		return webevidence.MatchResult{}, fmt.Errorf("unrecognized embedded fingerprint bundle")
	}
	binary := os.Getenv("FINGERPRINT_WORKER_BINARY")
	if binary == "" {
		binary = "fingerprint-worker"
	}
	expected := input.ExpectedBundle
	if expected == "" {
		expected = fb.EmbeddedBundle
	}
	if result, handled, err := p.matchRPC(ctx, input, binary, expected, schema, false); handled {
		return result, err
	}
	select {
	case p.slot <- struct{}{}:
	case <-ctx.Done():
		return webevidence.MatchResult{}, context.Cause(ctx)
	}
	releaseSlot := true
	defer func() {
		if releaseSlot {
			<-p.slot
		}
	}()
	if ctx.Err() != nil {
		return webevidence.MatchResult{}, context.Cause(ctx)
	}
	if p.cmd != nil && (p.binary != binary || p.bundle != expected || p.schema != schema) {
		p.stop()
		p.optionsProfile = ""
		p.concurrent = false
	}
	if len(input.Templates) > 0 || input.WebScanOptions != nil && (p.optionsProfile != webevidence.WebScanOptionsProfile || p.optionsBinary != binary) {
		rawCap, err := runHelperCapabilities(ctx, binary, "--capabilities")
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return webevidence.MatchResult{}, fmt.Errorf("fingerprint helper --capabilities timed out: %w", err)
			}
			return webevidence.MatchResult{}, fmt.Errorf("fingerprint helper cannot honor independent scan options: %w", err)
		}
		var cap struct {
			OptionsProfile string `json:"web_scan_options_profile"`
			NucleiProfile  string `json:"nuclei_fingerprint_profile"`
			Concurrent     int    `json:"concurrent_match_items"`
		}
		if json.Unmarshal(rawCap, &cap) != nil || cap.OptionsProfile != webevidence.WebScanOptionsProfile {
			return webevidence.MatchResult{}, fmt.Errorf("fingerprint helper cannot honor independent scan options")
		}
		if len(input.Templates) > 0 && cap.NucleiProfile != rulelib.NucleiExecutionProfileFingerprint {
			return webevidence.MatchResult{}, fmt.Errorf("fingerprint helper cannot execute Nuclei identification templates")
		}
		p.optionsProfile = cap.OptionsProfile
		p.optionsBinary = binary
		p.nucleiProfile = cap.NucleiProfile
		p.concurrent = cap.Concurrent == 8
	}
	if p.cmd == nil {
		var args []string
		if schema == "" && expected == fb.LegacyEmbeddedBundle {
			args = []string{"--legacy-embedded"}
		}
		if schema != "" {
			file, err := resolve(ctx)
			if err != nil {
				return webevidence.MatchResult{}, fmt.Errorf("prepare fingerprint cache: %w", err)
			}
			args = []string{"--bundle-file", file}
		}
		path, err := exec.LookPath(binary)
		if err != nil {
			return webevidence.MatchResult{}, err
		}
		command, arguments := path, args
		// Nice before exec so every Go runtime thread inherits the background
		// compilation priority. Admission and network collectors stay responsive.
		if nice, err := exec.LookPath("nice"); err == nil && runtime.GOOS != "windows" {
			command, arguments = nice, append([]string{"-n", "2", path}, args...)
		}
		p.cmd = exec.CommandContext(context.Background(), command, arguments...)
		setProcessGroup(p.cmd)
		p.binary = binary
		p.bundle = expected
		p.schema = schema
		p.cmd.Env = []string{"NO_COLOR=1", "SHEN_HELPER_READY=1", helperGoLimit(), p.helperMemoryLimit()}
		p.stderr = &stderrTail{limit: 32 << 10}
		p.cmd.Stderr = p.stderr
		p.stdin, err = p.cmd.StdinPipe()
		if err != nil {
			p.cmd = nil
			return webevidence.MatchResult{}, err
		}
		output, err := p.cmd.StdoutPipe()
		if err != nil {
			p.stdin.Close()
			p.cmd = nil
			return webevidence.MatchResult{}, err
		}
		p.scanner = bufio.NewScanner(output)
		p.scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
		if err = p.cmd.Start(); err != nil {
			p.stdin.Close()
			output.Close()
			p.cmd = nil
			return webevidence.MatchResult{}, err
		}
		p.done = make(chan error, 1)
		releaseProcess := p.resources.trackTool(toolFingerprint, p.cmd.Process.Pid)
		p.markReady = p.resources.helperReadiness(p.cmd.Process.Pid)
		go func(cmd *exec.Cmd, done chan error) { err := cmd.Wait(); releaseProcess(); done <- err }(p.cmd, p.done)
	}
	if p.concurrent {
		p.rpcMu.Lock()
		if p.rpc == nil {
			p.rpc = &fingerprintRPC{binary: binary, bundle: expected, schema: schema, nucleiProfile: p.nucleiProfile, stdin: p.stdin, pending: map[string]chan fingerprintReply{}}
		}
		p.rpcMu.Unlock()
		// The pending set now owns the busy token until the last response. Idle
		// helper reclamation therefore keeps using the existing slot fence.
		if result, handled, err := p.matchRPC(ctx, input, binary, expected, schema, true); handled {
			releaseSlot = false
			return result, err
		}
	}
	type reply struct {
		result webevidence.MatchResult
		err    error
	}
	done := make(chan reply, 1)
	stdin, scanner := p.stdin, p.scanner
	go func() {
		if err := json.NewEncoder(stdin).Encode(input); err != nil {
			done <- reply{err: err}
			return
		}
		for {
			if !scanner.Scan() {
				err := scanner.Err()
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				done <- reply{err: err}
				return
			}
			var ready struct {
				Protocol    string `json:"protocol"`
				Initialized bool   `json:"initialized"`
				ID          string `json:"id"`
			}
			if json.Unmarshal(scanner.Bytes(), &ready) == nil && ready.Protocol == webevidence.Protocol && ready.Initialized && ready.ID == "" {
				// Initialization ended before target-network execution. The memory
				// sampler must still publish a read started after this event.
				p.markReady()
				continue
			}
			break
		}
		var output webevidence.MatchResult
		err := json.Unmarshal(scanner.Bytes(), &output)
		if err == nil && (output.Protocol != webevidence.Protocol || output.ID != input.ID || output.Bundle != expected) {
			err = fmt.Errorf("fingerprint helper reply identity mismatch")
		}
		if err == nil && output.Error != "" {
			err = fmt.Errorf("%s", output.Error)
		}
		done <- reply{output, err}
	}()
	select {
	case <-ctx.Done():
		p.stop()
		<-done
		return webevidence.MatchResult{}, context.Cause(ctx)
	case reply := <-done:
		if reply.err != nil {
			detail := p.stderr.String()
			p.stop()
			return reply.result, fmt.Errorf("%w: %s", reply.err, strings.TrimSpace(detail))
		}
		p.markReady()
		return reply.result, nil
	}
}
func (p *fingerprintProcess) helperMemoryLimit() string {
	if p.resources != nil {
		if total, ok := p.resources.metrics()["mem_total_mib"].(float64); ok && total > 0 && total <= 2560 {
			return "GOMEMLIMIT=256MiB"
		}
	}
	return "GOMEMLIMIT=280MiB"
}

func (p *fingerprintProcess) stop() {
	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	p.stopLocked()
}

func (p *fingerprintProcess) stopLocked() {
	if p.cmd == nil {
		return
	}
	killProcessGroup(p.cmd.Process)
	p.stdin.Close()
	<-p.done
	p.cmd = nil
	p.scanner = nil
	p.stdin = nil
	if p.rpc != nil {
		for id, reply := range p.rpc.pending {
			reply <- fingerprintReply{err: errors.New("fingerprint helper stopped")}
			delete(p.rpc.pending, id)
		}
		p.rpc = nil
	}
}

// A single reader routes replies by ID. Pipe writes are short and serialized;
// network execution never owns the IPC write lock or blocks local IR replies.
func (p *fingerprintProcess) readMatchReplies(rpc *fingerprintRPC, scanner *bufio.Scanner, ready func()) {
	for scanner.Scan() {
		var result webevidence.MatchResult
		var initialized struct {
			Initialized bool `json:"initialized"`
		}
		if json.Unmarshal(scanner.Bytes(), &initialized) == nil && initialized.Initialized {
			ready()
			continue
		}
		err := json.Unmarshal(scanner.Bytes(), &result)
		p.rpcMu.Lock()
		if p.rpc != rpc {
			p.rpcMu.Unlock()
			return
		}
		ch := rpc.pending[result.ID]
		if err != nil || ch == nil || result.Protocol != webevidence.Protocol || result.Bundle != rpc.bundle {
			p.rpcMu.Unlock()
			p.failMatchRPC(rpc, errors.New("fingerprint helper reply identity mismatch"))
			return
		}
		if result.Error != "" {
			err = errors.New(result.Error)
		}
		delete(rpc.pending, result.ID)
		if len(rpc.pending) == 0 {
			<-p.slot
		}
		ready()
		ch <- fingerprintReply{result, err}
		p.rpcMu.Unlock()
	}
	err := scanner.Err()
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	p.failMatchRPC(rpc, err)
}

func (p *fingerprintProcess) failMatchRPC(rpc *fingerprintRPC, err error) {
	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.rpc != rpc {
		return
	}
	busy := len(rpc.pending) > 0
	if !busy {
		// Idle EOF must not race a caller that already owns the startup/reclaim
		// token. That caller handles the dead pipe on its own bounded exchange.
		select {
		case p.slot <- struct{}{}:
			defer func() { <-p.slot }()
		default:
			return
		}
	}
	for id, ch := range rpc.pending {
		ch <- fingerprintReply{err: err}
		delete(rpc.pending, id)
	}
	p.stopLocked()
	if busy {
		<-p.slot
	}
}

func (p *fingerprintProcess) matchRPC(ctx context.Context, input webevidence.MatchRequest, binary, bundle, schema string, ownsSlot bool) (webevidence.MatchResult, bool, error) {
	if err := ctx.Err(); err != nil && !ownsSlot {
		return webevidence.MatchResult{}, true, context.Cause(ctx)
	}
	p.rpcMu.Lock()
	rpc := p.rpc
	if rpc == nil || rpc.binary != binary || rpc.bundle != bundle || rpc.schema != schema {
		p.rpcMu.Unlock()
		return webevidence.MatchResult{}, false, nil
	}
	if len(input.Templates) > 0 && rpc.nucleiProfile != rulelib.NucleiExecutionProfileFingerprint {
		p.rpcMu.Unlock()
		if ownsSlot {
			<-p.slot
		}
		return webevidence.MatchResult{}, true, fmt.Errorf("fingerprint helper cannot execute Nuclei identification templates")
	}
	if _, exists := rpc.pending[input.ID]; exists {
		p.rpcMu.Unlock()
		if ownsSlot {
			<-p.slot
		}
		return webevidence.MatchResult{}, true, errors.New("duplicate fingerprint request ID")
	}
	if len(rpc.pending) >= 8 {
		p.rpcMu.Unlock()
		return webevidence.MatchResult{}, false, nil
	}
	if !ownsSlot && len(rpc.pending) == 0 {
		select {
		case p.slot <- struct{}{}:
		default:
			p.rpcMu.Unlock()
			return webevidence.MatchResult{}, false, nil
		}
	}
	ch := make(chan fingerprintReply, 1)
	rpc.pending[input.ID] = ch
	if !rpc.started {
		rpc.started = true
		go p.readMatchReplies(rpc, p.scanner, p.markReady)
	}
	p.rpcMu.Unlock()
	written := make(chan error, 1)
	go func() {
		rpc.writeMu.Lock()
		defer rpc.writeMu.Unlock()
		written <- json.NewEncoder(rpc.stdin).Encode(input)
	}()
	select {
	case err := <-written:
		if err != nil {
			p.failMatchRPC(rpc, err)
			return webevidence.MatchResult{}, true, err
		}
	case <-ctx.Done():
		p.failMatchRPC(rpc, context.Cause(ctx))
		<-written
		return webevidence.MatchResult{}, true, context.Cause(ctx)
	}
	select {
	case reply := <-ch:
		return reply.result, true, reply.err
	case <-ctx.Done():
		p.failMatchRPC(rpc, context.Cause(ctx))
		return webevidence.MatchResult{}, true, context.Cause(ctx)
	}
}

// Identity is checked once per Agent/client lifetime. Tools are changed during a
// drained Worker upgrade, followed by Agent restart, never underneath a run.
func discoverWebCapabilities() (string, string, string) {
	p, b, s, _ := discoverWebCapabilitiesFull()
	return p, b, s
}
func discoverWebCapabilitiesFull() (string, string, string, string) {
	return discoverWebCapabilitiesWith(func(binary, argument string) ([]byte, error) {
		return runHelperCapabilities(context.Background(), binary, argument)
	})
}

func discoverWebCapabilitiesWith(identity func(string, string) ([]byte, error)) (string, string, string, string) {
	binary, present := webProbeBinary()
	if !present {
		return "", "", "", ""
	}
	raw, err := identity(binary, "--capabilities")
	if err != nil {
		return "", "", "", ""
	}
	var profile struct {
		Enrichment string `json:"enrichment_profile"`
		Protocol   string `json:"protocol"`
		Profile    string `json:"profile"`
		Admission  string `json:"request_admission"`
		Stream     string `json:"stream_protocol"`
	}
	if json.Unmarshal(raw, &profile) != nil || profile.Protocol != webevidence.Protocol || profile.Profile != webevidence.Profile || profile.Admission != "loopback-v2" || profile.Stream != "jsonl-item-v1" {
		return "", "", "", ""
	}
	matcher := os.Getenv("FINGERPRINT_WORKER_BINARY")
	if matcher == "" {
		matcher = "fingerprint-worker"
	}
	raw, err = identity(matcher, "--bundle")
	if err != nil || strings.TrimSpace(string(raw)) != webevidence.FingerprintBundle {
		return "", "", "", ""
	}
	embedded := strings.TrimSpace(string(raw))
	enrichment := ""
	if profile.Enrichment == webevidence.EnrichmentProfile {
		enrichment = profile.Enrichment
	}
	raw, err = identity(matcher, "--capabilities")
	var capabilities fb.Capabilities
	if err == nil && json.Unmarshal(raw, &capabilities) == nil && capabilities.Schema == fb.Schema && capabilities.EngineRevision == fb.EngineRevision && capabilities.SelectionProfile == fb.SelectionProfile && capabilities.EmbeddedBundle == embedded {
		return profile.Profile, embedded, capabilities.Schema, enrichment
	}
	return profile.Profile, embedded, "", enrichment
}

func supportedFingerprintSchema(schema string) bool {
	return schema == fb.Schema || schema == fb.LegacySchema
}

// Advertise v2 only when both installed helpers explicitly attest it. Legacy
// profile/schema advertisement remains independent and continues to claim v1.
func discoverFullExecutionProfile() string {
	return discoverFullExecutionWith(func(binary, argument string) ([]byte, error) {
		return runHelperCapabilities(context.Background(), binary, argument)
	})
}

func discoverFullExecutionWith(identity func(string, string) ([]byte, error)) string {
	probe, ok := webProbeBinary()
	if !ok {
		return ""
	}
	matcher := os.Getenv("FINGERPRINT_WORKER_BINARY")
	if matcher == "" {
		matcher = "fingerprint-worker"
	}
	for _, binary := range []string{probe, matcher} {
		rawCap, err := identity(binary, "--capabilities")
		var cap struct {
			ExecutionProfile string `json:"execution_profile"`
			FullProfile      string `json:"full_profile"`
		}
		if err != nil || json.Unmarshal(rawCap, &cap) != nil || (cap.ExecutionProfile != webevidence.FullProfile && cap.FullProfile != webevidence.FullProfile) {
			return ""
		}
	}
	return webevidence.FullProfile
}

// sameOriginOrHTTPSUpgrade permits same-origin navigation as well as controlled
// same-host HTTP->HTTPS upgrades (80->443 or same-port upgrade) while keeping
// all connections strictly pinned to ConnectIP.
func isHTTPSDowngrade(from, to *url.URL) bool {
	if from == nil || to == nil {
		return false
	}
	return from.Scheme == "https" && to.Scheme == "http" && equalHost(from.Hostname(), to.Hostname())
}

func sameOriginOrHTTPSUpgrade(base, target *url.URL) bool {
	if base == nil || target == nil || !equalHost(target.Hostname(), base.Hostname()) {
		return false
	}
	if target.Scheme == base.Scheme && urlPort(target) == urlPort(base) {
		return true
	}
	return base.Scheme == "http" && target.Scheme == "https" && (urlPort(base) == urlPort(target) || (urlPort(base) == "80" && urlPort(target) == "443"))
}

func allowedWebEntryURL(base, target *url.URL, alternate bool) bool {
	if base == nil || target == nil || target.User != nil || target.Fragment != "" || target.Opaque != "" || (target.Scheme != "http" && target.Scheme != "https") {
		return false
	}
	if sameOriginOrHTTPSUpgrade(base, target) {
		return true
	}
	return alternate && sameAuthority(target, base)
}

func startWebProbeAdmission(ctx context.Context, inputID, fixedIP string, base *url.URL, alternate bool, limit *webAdmissionLimit) (string, string, func(), error) {
	ctx = context.WithValue(ctx, helperHTTPKey{}, true)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	token, err := RandomID()
	if err != nil {
		listener.Close()
		return "", "", nil, err
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	localOperations := map[int]string{}
	httpsLocked := base != nil && base.Scheme == "https" && !alternate
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		if r.Method != http.MethodPost || r.URL.Path != "/admit" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		var item struct {
			ID         string `json:"id"`
			URL        string `json:"url"`
			Wait       *bool  `json:"wait,omitempty"`
			RequestSeq int    `json:"request_seq,omitempty"`
		}
		bodyLimit := int64(4097)
		if limit != nil {
			bodyLimit = 8193
		}
		if json.NewDecoder(io.LimitReader(r.Body, bodyLimit)).Decode(&item) != nil || item.ID != inputID {
			http.Error(w, "invalid item", 400)
			return
		}
		target, err := url.Parse(item.URL)
		if err != nil || !allowedWebEntryURL(base, target, alternate) {
			http.Error(w, "outside entry", 400)
			return
		}
		var batchLimit httpPermitBatchLimit
		if limit != nil {
			status, message := func() (int, string) {
				if !strings.EqualFold(target.Hostname(), base.Hostname()) {
					return 400, "outside exact entry host"
				}
				limit.entry.mu.Lock()
				defer limit.entry.mu.Unlock()
				if httpsLocked && target.Scheme == "http" {
					return 400, "https downgrade blocked"
				}
				if base.Scheme == "http" && target.Scheme == "https" && (!alternate || item.RequestSeq > 1) {
					httpsLocked = true
				}
				maximum := limit.entry.maximum
				if maximum <= 0 {
					maximum = 8
				}
				if item.RequestSeq < 1 || item.RequestSeq > maximum {
					return 400, "invalid logical request sequence"
				}
				if limit.exactURL && (target.Scheme != base.Scheme || urlPort(target) != urlPort(base) || target.EscapedPath() != base.EscapedPath() || target.RawQuery != base.RawQuery || target.ForceQuery != base.ForceQuery) {
					return 400, "outside supplemental URL"
				}
				if prior, exists := localOperations[item.RequestSeq]; exists && prior != item.URL {
					return 400, "logical request URL changed"
				}
				key := item.ID + "/" + strconv.Itoa(item.RequestSeq)
				if limit.entry.operations == nil {
					limit.entry.operations = map[string]string{}
				}
				if prior, exists := limit.entry.operations[key]; exists {
					if prior != item.URL {
						return 400, "logical request URL changed"
					}
				} else {
					if limit.entry.used >= maximum || limit.maxRequests > 0 && len(localOperations) >= limit.maxRequests {
						return 429, "entry request budget exhausted"
					}
					limit.entry.used++
					limit.entry.operations[key] = item.URL
					localOperations[item.RequestSeq] = item.URL
				}
				batchLimit = httpPermitBatchLimit{remaining: maximum - limit.entry.used + 1, multi: len(limit.entry.operations) >= 3}
				if limit.maxRequests > 0 {
					batchLimit.remaining = min(batchLimit.remaining, limit.maxRequests-len(localOperations)+1)
				}
				return 0, ""
			}()
			if status != 0 {
				http.Error(w, message, status)
				return
			}
		}
		permitPort := urlPort(target)
		if sameOriginOrHTTPSUpgrade(base, target) && urlPort(base) != permitPort {
			permitPort = urlPort(base)
		}
		if limit != nil && limit.permitPort != "" {
			permitPort = limit.permitPort
		}
		wait := item.Wait == nil || *item.Wait
		permitCtx := r.Context()
		if limit != nil {
			permitCtx = context.WithValue(permitCtx, httpPermitBatchLimitKey{}, batchLimit)
		}
		deadline, err := admitHTTPPermitMode(permitCtx, fixedIP, target.Hostname(), permitPort, wait)
		if err != nil {
			status, reason := localAdmissionFailureStatus(err)
			http.Error(w, reason, status)
			return
		}
		now := time.Now()
		json.NewEncoder(w).Encode(map[string]int64{
			"valid_for_ms": max(int64(0), deadline.Sub(now).Milliseconds()),
			"waited_ms":    now.Sub(started).Milliseconds(),
		})
	})
	go server.Serve(listener)
	return "http://" + listener.Addr().String() + "/admit", token, func() { server.Close() }, nil
}

func validateWebProbeResult(input webevidence.ProbeRequest, result webevidence.ProbeResult) error {
	if err := validateWebResult(input, result); err == nil {
		return nil
	} else if input.EnrichmentProfile == "" || input.Step == "supplement" {
		return err
	}
	if result.ID != input.ID || result.Protocol != webevidence.Protocol || result.CFFSHA256 != input.CFFSHA256 {
		return fmt.Errorf("web helper contract/digest mismatch")
	}
	base, err := parseWebURL(input.URL)
	if err != nil {
		return err
	}
	observed, err := parseWebURL(result.Response.URL)
	if err != nil {
		return err
	}
	if input.EnrichmentProfile != webevidence.EnrichmentProfile || result.EnrichmentProfile != input.EnrichmentProfile || result.Profile != webevidence.Profile || result.InputURL != input.URL {
		return fmt.Errorf("web helper enrichment identity mismatch")
	}
	limit := input.MaxRequests
	if limit <= 0 {
		limit = 8
	}
	if result.Requests < 1 || result.Requests > limit || len(result.Attempts) < 1 || len(result.Icons) > 2 || result.Requests != len(result.Attempts) {
		return fmt.Errorf("invalid web request/attempt budget")
	}
	primaryCount := len(result.Attempts) - len(result.Icons)
	if primaryCount < 1 {
		return fmt.Errorf("invalid primary/icon attempt partition")
	}
	for index, icon := range result.Icons {
		attempt := result.Attempts[primaryCount+index]
		u, err := parseWebURL(icon.URL)
		if err != nil || !webOrigin(u, observed) || icon.ConnectIP != input.ConnectIP || !sameWebURL(attempt.URL, icon.URL) || attempt.StatusCode != icon.StatusCode || attempt.BodySHA256 != icon.BodySHA256 {
			return fmt.Errorf("icon escaped primary origin or attempt trace")
		}
	}
	edges := make(map[int]webevidence.RedirectStep)
	lastEdge := -1
	followed := 0
	finalIndex := primaryCount - 1
	for _, edge := range result.Redirects {
		if edge.AttemptIndex <= lastEdge || edge.AttemptIndex < 0 || edge.AttemptIndex >= primaryCount {
			return fmt.Errorf("invalid redirect trace ordering")
		}
		lastEdge = edge.AttemptIndex
		from := result.Attempts[edge.AttemptIndex]
		if !sameWebURL(from.URL, edge.FromURL) || from.StatusCode != edge.StatusCode || !redirectStatus(from.StatusCode) {
			return fmt.Errorf("redirect source does not match attempt")
		}
		u, _ := parseWebURL(from.URL)
		ref, err := url.Parse(strings.TrimSpace(from.Headers.Get("Location")))
		var target *url.URL
		if err == nil {
			target = u.ResolveReference(ref)
			target.Fragment = ""
			target.RawFragment = ""
			target.Scheme = strings.ToLower(target.Scheme)
		}
		if edge.Outcome == "followed" {
			followed++
			if followed > 3 || target == nil || target.User != nil || !sameOriginOrHTTPSUpgrade(u, target) || !sameWebURL(target.String(), edge.ToURL) || edge.AttemptIndex+1 >= primaryCount || !sameWebURL(result.Attempts[edge.AttemptIndex+1].URL, edge.ToURL) {
				return fmt.Errorf("unrelated or noncontiguous redirect")
			}
		} else {
			switch edge.Outcome {
			case "blocked_cross_origin", "blocked_downgrade", "invalid_location", "missing_location", "location_too_long", "loop", "hop_limit", "skipped_budget", "canceled", "fetch_failed":
			default:
				return fmt.Errorf("unknown stopped redirect outcome")
			}
			switch edge.Outcome {
			case "blocked_cross_origin":
				if target == nil || sameOriginOrHTTPSUpgrade(u, target) {
					return fmt.Errorf("cross-origin stop has no cross-origin destination")
				}
			case "blocked_downgrade":
				if target == nil || !isHTTPSDowngrade(u, target) {
					return fmt.Errorf("downgrade stop has no https->http destination")
				}
			case "loop":
				seen := false
				for _, attempt := range result.Attempts[:edge.AttemptIndex+1] {
					if target != nil && sameWebURL(target.String(), attempt.URL) {
						seen = true
					}
				}
				if !seen {
					return fmt.Errorf("loop stop is not a loop")
				}
			case "hop_limit":
				if followed != 3 {
					return fmt.Errorf("redirect hop-limit stop before limit")
				}
			case "skipped_budget":
				if result.Requests < limit {
					return fmt.Errorf("redirect budget stop before limit")
				}
			case "missing_location":
				if strings.TrimSpace(from.Headers.Get("Location")) != "" {
					return fmt.Errorf("missing-location stop has a location")
				}
			}
			if edge.ToURL != "" && (target == nil || target.String() != edge.ToURL) {
				return fmt.Errorf("stopped destination mismatch")
			}
			failed := (edge.Outcome == "fetch_failed" || edge.Outcome == "canceled") && edge.AttemptIndex+2 == primaryCount
			if failed {
				attempt := result.Attempts[edge.AttemptIndex+1]
				next, err := parseWebURL(attempt.URL)
				if err != nil || !sameOriginOrHTTPSUpgrade(u, next) || !sameWebURL(attempt.URL, edge.ToURL) || attempt.StatusCode != 0 || attempt.Error == "" {
					return fmt.Errorf("invalid failed redirect attempt")
				}
				finalIndex = edge.AttemptIndex
			} else if edge.AttemptIndex != primaryCount-1 {
				return fmt.Errorf("stopped redirect was fetched")
			}
		}
		edges[edge.AttemptIndex] = edge
	}
	httpsLocked := base.Scheme == "https" && !input.AlternateScheme
	for index, response := range result.Attempts[:primaryCount] {
		if redirectStatus(response.StatusCode) {
			if _, ok := edges[index]; !ok {
				return fmt.Errorf("redirect response omitted its terminal/followed trace")
			}
		}
		u, err := parseWebURL(response.URL)
		if err != nil || response.ConnectIP != input.ConnectIP || !allowedWebEntryURL(base, u, input.AlternateScheme) {
			return fmt.Errorf("attempt escaped fixed endpoint")
		}
		if httpsLocked && u.Scheme == "http" {
			return fmt.Errorf("web helper downgraded from https to http")
		}
		if u.Scheme == "https" && (response.StatusCode > 0 || !input.AlternateScheme) {
			httpsLocked = true
		}
		if index == 0 {
			if !sameWebURL(response.URL, input.URL) {
				return fmt.Errorf("unrelated first attempt")
			}
		} else {
			previous := result.Attempts[index-1]
			edge, exists := edges[index-1]
			fallback := index == 1 && previous.StatusCode == 0 && input.AlternateScheme && u.Scheme != base.Scheme && sameAuthority(u, base) && u.EscapedPath() == base.EscapedPath() && u.RawQuery == base.RawQuery
			traced := exists && (edge.Outcome == "followed" || edge.Outcome == "fetch_failed" || edge.Outcome == "canceled") && sameWebURL(response.URL, edge.ToURL)
			if !traced && !fallback {
				return fmt.Errorf("untraced HTTP path/scheme change")
			}
		}
	}
	last := result.Attempts[finalIndex]
	if !sameWebURL(last.URL, result.Response.URL) || last.StatusCode != result.Response.StatusCode || last.BodySHA256 != result.Response.BodySHA256 || result.Response.ConnectIP != input.ConnectIP {
		return fmt.Errorf("final response does not match primary attempt")
	}
	if result.Response.Completeness == "full" && (len(result.Response.Body) > webevidence.MaxBody || result.Response.DecodedBytes != len(result.Response.Body) || webevidence.SHA256(result.Response.Body) != result.Response.BodySHA256) {
		return fmt.Errorf("response body integrity mismatch")
	}
	return nil
}
