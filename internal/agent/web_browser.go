package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"scanplatform/internal/webevidence"
)

const (
	browserMaxRequests     = 96
	browserMinAvailableMiB = 420
)

func browserTask(payload []byte) bool {
	var p webevidence.BrowserAssignment
	return json.Unmarshal(payload, &p) == nil && p.Phase == "browser"
}

func (a *Agent) browserTaskLimit() int {
	_ = a.browserAvailability()
	return max(1, a.browserMaxTasks)
}

func (a *Agent) canAdmitBrowser() bool {
	if !a.canAdmitWork() {
		return false
	}
	a.mu.Lock()
	count := len(a.active)
	activeBrowsers := 0
	for _, t := range a.active {
		if t.browser {
			activeBrowsers++
		}
	}
	a.mu.Unlock()
	if count >= max(1, a.cfg.MaxTasks) {
		return false
	}
	metrics := a.resources.metrics()
	availableMiB, _ := metrics["mem_available_mib"].(float64)
	if activeBrowsers >= min(a.browserTaskLimit(), browserConcurrency(availableMiB)) {
		return false
	}
	if available, ok := metrics["mem_available_mib"].(float64); ok && available < browserMinAvailableMiB {
		return false
	}
	// Context count, task/connection slots, the memory floor and PSI bound
	// this lane. CPU used by a native sweep must not strand ready render work.
	used, _ := a.connectionEstimate()
	// Keep at least one connection available for the ordinary lane.
	return used+3 <= a.cfg.EndpointConcurrency
}

func (a *Agent) runBrowserTask(ctx context.Context, task Task, emit func(Observation) error) (runErr error) {
	var p httpPayload
	if err := json.Unmarshal(task.Payload, &p); err != nil {
		return &TaskError{Reason: "invalid browser payload", Retryable: false}
	}
	if p.WebBrowserProfile != webevidence.BrowserProfile || len(p.Endpoints) != 1 {
		return &TaskError{Reason: "unsupported browser assignment", Retryable: false}
	}
	ep := p.Endpoints[0]
	if p.RulesRef != "" && (task.RunID == "" || p.RulesRef != task.RunID+":http" || p.Rules != nil) {
		return &TaskError{Reason: "browser rules reference changed frozen run scope", Retryable: false}
	}
	identity := p.BrowserParent.Identity
	identity.TaskID = task.ID
	identity.AttemptNo = task.AttemptNo
	identity.Segment = 0
	id, err := RandomID()
	if err != nil {
		return err
	}
	result := webevidence.BrowserResult{ID: id, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, Identity: identity, Parent: p.BrowserParent, CFFSHA256: p.BrowserCFFSHA256, Engine: "wappalyzer-browser"}
	accounting := &webevidence.BrowserAccounting{}
	if p.BrowserDeadline.IsZero() {
		return &TaskError{Reason: "browser assignment has no fixed deadline", Retryable: false}
	}
	ctx, cancelTask := context.WithDeadline(ctx, p.BrowserDeadline)
	defer cancelTask()
	ctx = a.withHTTPBudget(ctx, task)
	defer finishHTTPFetchBudget(ctx, &runErr)
	defer settleHTTPBudget(ctx)
	defer finishHTTPOwnershipBudget(ctx)
	permits := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	closeFetch := func() error { return nil }
	finish := func(reason string, stopReason ...string) error {
		if err := closeFetch(); err != nil {
			return err
		}
		settleHTTPBudget(ctx)
		// The helper reports logical requests. Only this Agent owns central
		// permit accounting; never accept a helper-supplied grant attestation.
		grants := p.BrowserRequestsUsed + int(permits.grants.Load())
		if permits.localFetch {
			// Control reserved the remaining allowance up front. Actual sends
			// belong in fetch checkpoints, never in the charged-budget field.
			permits.fetchMu.Lock()
			grants = p.BrowserRequestsUsed
			if permits.fetchLimitKnown {
				grants += permits.fetchRequestLimit
			}
			actual := 0
			for _, count := range permits.fetchCounts {
				actual += int(count.ActualSent)
			}
			permits.fetchMu.Unlock()
			accounting.ActualSent = &actual
		}
		result.PermitGrants = &grants
		accounting.LogicalAttempts, accounting.PermitGrants = result.Requests, &grants
		if reason != "" {
			a.log.Warn("browser collection incomplete", "task_id", task.ID, "error", reason)
			result.Complete = false
			result.Error = reason
			result.StopReason = "browser-error"
			if len(stopReason) > 0 {
				result.StopReason = stopReason[0]
			}
		}
		obs := Observation{Kind: "http", Target: endpointTarget(ep), IP: p.BrowserConnectIP, URL: p.BrowserURL, Port: ep.Port, WorkKey: ep.WorkKey, ExecutionProfile: webevidence.BrowserProfile, Outcome: "incomplete", Coverage: "partial", Browser: &webevidence.BrowserStage{Profile: webevidence.BrowserProfile, State: "partial", StopReason: result.StopReason, Requests: result.Requests}}
		if result.JSDOMEnabled == nil {
			enabled := p.WebScanOptions == nil || p.WebScanOptions.JSDOM
			result.JSDOMEnabled = &enabled
		}
		a.recordBrowserAvailability(result, p.WebScanOptions != nil && p.WebScanOptions.Screenshot)
		result = compactBrowserEvidence(result)
		obs.Browser.JSDOM = result.JSDOM
		if result.WAF != nil && result.WAF.Blocked {
			obs.Browser.StopReason = "waf-blocked"
		}
		raw, _ := json.Marshal(map[string]any{"browser": result, "browser_accounting": accounting})
		obs.Evidence = string(raw)
		return emit(obs)
	}
	var cff []byte
	jsEnabled := p.WebScanOptions == nil || p.WebScanOptions.JSDOM
	if p.BrowserJSDOMRequired != nil {
		jsEnabled = jsEnabled && *p.BrowserJSDOMRequired
	}
	cached := !jsEnabled
	if !cached && p.RulesRef != "" {
		cff, cached = a.ruleSets.cff(p.RulesRef)
	}
	if !cached {
		rules, err := a.resolveTaskRules(ctx, task, p.RulesRef, p.Rules, "http")
		if err != nil {
			return finish(err.Error())
		}
		// Resolving a referenced set already builds its existing cached CFF.
		cff, cached = a.ruleSets.cff(p.RulesRef)
		if !cached {
			cff, err = buildHTTPXCFF(rules)
			if err != nil {
				return finish(err.Error())
			}
		}
	}
	if jsEnabled && webevidence.SHA256(cff) != p.BrowserCFFSHA256 {
		return finish("browser frozen CFF hash mismatch", "browser-assignment-error")
	}
	u, err := url.Parse(p.BrowserURL)
	if err != nil || u.Hostname() == "" {
		return finish("invalid fixed browser URL", "browser-assignment-error")
	}
	// Validate the pinned address through the same Agent target policy as HTTP.
	ip, err := a.httpDialHost(ctx, u.Hostname(), urlPort(u), p.BrowserConnectIP, u.Hostname())
	if err != nil || ip != p.BrowserConnectIP {
		return finish("browser pinned address is not authorized", "browser-assignment-error")
	}
	remaining := browserMaxRequests - p.BrowserRequestsUsed
	if remaining < 0 {
		remaining = 0
	}
	seedValid := validBrowserSeedForTarget(p.BrowserSeed, u)
	if remaining == 0 && !seedValid {
		return finish("browser cumulative request budget exhausted", "cumulative-budget")
	}
	if p.BrowserDeadline.IsZero() || !time.Now().Before(p.BrowserDeadline) {
		return finish("browser cumulative deadline exhausted", "cumulative-deadline")
	}
	releaseIP, err := a.acquireHelperHTTPTarget(ctx, ip)
	if err != nil {
		return context.Cause(ctx)
	}
	defer releaseIP()
	pageTimeout := 10 * time.Second
	if p.WebScanOptions != nil && p.WebScanOptions.Screenshot {
		pageTimeout = 20 * time.Second
	}
	budget := &webEntryBudget{maximum: remaining}
	inputOptions := p.WebScanOptions
	if inputOptions != nil {
		copyOptions := *inputOptions
		copyOptions.JSDOM = jsEnabled
		inputOptions = &copyOptions
	}
	result.JSDOMEnabled = &jsEnabled
	binary, ok := webProbeBinary()
	if !ok {
		return finish("web browser helper is not installed", "browser-unavailable")
	}
	defer func() { _ = closeFetch() }()
	var collected webevidence.BrowserCollection
	var priorRequests int
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			id, err = RandomID()
			if err != nil {
				return err
			}
			result.ID = id
		}
		attemptRemaining := remaining - budget.count()
		if attemptRemaining < 0 {
			attemptRemaining = 0
		}
		if attemptRemaining == 0 && !seedValid {
			return finish("browser cumulative request budget exhausted", "cumulative-budget")
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		entryTimeout := pageTimeout
		if until := time.Until(p.BrowserDeadline); until > 4*time.Second && until-2500*time.Millisecond < entryTimeout {
			entryTimeout = until - 2500*time.Millisecond
		}
		priorRequests = budget.count()
		input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{WebScanOptions: inputOptions, ID: id, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, ExecutionProfile: webevidence.BrowserProfile, Identity: identity, URL: p.BrowserURL, ConnectIP: ip, Host: p.BrowserHost, HTTPHost: p.BrowserHost, SNI: p.BrowserSNI, TLSSNI: p.BrowserSNI, CFF: cff, CFFSHA256: p.BrowserCFFSHA256, MaxRequests: attemptRemaining, EntryTimeoutMillis: int(entryTimeout / time.Millisecond), TimeoutMillis: 10000}, Parent: p.BrowserParent, Seed: p.BrowserSeed, RenderScope: task.RunID}
		if attemptRemaining > 0 {
			closeAdmission, err := startWebFetch(ctx, &input.ProbeRequest, u, &webAdmissionLimit{entry: budget, maxRequests: attemptRemaining, maxResponseBody: webevidence.MaxBrowserResourceBody})
			if err != nil {
				return finish(err.Error())
			}
			closeFetch = closeAdmission
		} else if !seedValid {
			return finish("browser cumulative request budget exhausted", "cumulative-budget")
		}
		// IP/helper/pool admission consumes the fixed task budget, not the page's
		// render budget. The helper starts that one deadline after acquiring a slot.
		// Reclaim idle fingerprint-worker memory before helperHTTPExecution acquires
		// a.httpHelpers.RLock(), because reclaimIdleFingerprintsForBrowser also takes RLock().
		a.reclaimIdleFingerprintsForBrowser()
		endColdStart := a.beginBrowserColdStart(a.browser.needsStart())
		endOwner, err := a.helperHTTPExecution(ctx, ip)
		if err != nil {
			endColdStart()
			return finish(err.Error())
		}
		output, err := a.browser.run(ctx, binary, input, a.resources)
		endOwner()
		endColdStart()
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if attempt == 0 && isTransientBrowserFailure(err.Error()) && time.Until(p.BrowserDeadline) > 5*time.Second && (remaining-budget.count() > 0 || seedValid) {
				if closeErr := closeFetch(); closeErr != nil {
					return finish(closeErr.Error())
				}
				closeFetch = func() error { return nil }
				if strings.Contains(strings.ToLower(err.Error()), "browser helper ipc unresponsive") {
					a.browser.stop()
				} else {
					a.browser.stopIfIdle()
				}
				continue
			}
			result.Requests = budget.count() - priorRequests
			stopReason := "browser-error"
			if errors.Is(err, context.DeadlineExceeded) {
				stopReason = "browser-timeout"
			} else {
				for _, marker := range []string{"unavailable", "not installed", "no such file", "sandbox", "isolation"} {
					if strings.Contains(strings.ToLower(err.Error()), marker) {
						stopReason = "browser-unavailable"
						break
					}
				}
			}
			return finish(err.Error(), stopReason)
		}
		collected = webevidence.BrowserCollection{}
		if err = json.Unmarshal(output, &collected); err != nil {
			return finish("invalid browser helper JSON", "browser-protocol-error")
		}
		if attempt == 0 && !collected.Complete && isTransientBrowserFailure(collected.Error) && ctx.Err() == nil && time.Until(p.BrowserDeadline) > 5*time.Second && (remaining-budget.count() > 0 || seedValid) {
			if closeErr := closeFetch(); closeErr != nil {
				return finish(closeErr.Error())
			}
			closeFetch = func() error { return nil }
			a.browser.stopIfIdle()
			continue
		}
		break
	}
	result = collected.BrowserResult
	identityErr := webevidence.ValidateBrowserIdentity(result, identity, p.BrowserParent, p.BrowserCFFSHA256)
	if result.ID != id {
		identityErr = errors.New("browser result id mismatch")
	}
	if identityErr != nil {
		result = webevidence.BrowserResult{ID: id, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, Identity: identity, Parent: p.BrowserParent, CFFSHA256: p.BrowserCFFSHA256, Engine: "wappalyzer-browser", Requests: budget.count() - priorRequests}
		return finish(identityErr.Error(), "browser-protocol-error")
	}
	if collected.Accounting != nil {
		accounting.ActualSent = collected.Accounting.ActualSent
	}
	accounting.Mismatch = result.Requests != budget.count()-priorRequests || budget.count() < 0 || budget.count() > remaining
	a.browser.referenceScreenshot(task, &result)
	a.browser.noteScreenshot(task, result)
	return finish("")
}

func validBrowserSeedForTarget(seed *webevidence.Response, target *url.URL) bool {
	if seed == nil || target == nil {
		return false
	}
	return sameBrowserSeedURL(seed.URL, target.String()) &&
		seed.Completeness == "full" &&
		seed.StatusCode >= 200 && seed.StatusCode < 600 &&
		len(seed.Body) <= webevidence.MaxBody &&
		seed.DecodedBytes == len(seed.Body) &&
		seed.BodySHA256 == webevidence.SHA256(seed.Body)
}

func sameBrowserSeedURL(aRaw, bRaw string) bool {
	if aRaw == bRaw {
		return true
	}
	a, errA := url.Parse(aRaw)
	b, errB := url.Parse(bRaw)
	if errA != nil || errB != nil {
		return false
	}
	norm := func(u *url.URL) (string, string, string, string, string) {
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		return strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), urlPort(u), p, u.RawQuery
	}
	sa, ha, pa, pathA, qa := norm(a)
	sb, hb, pb, pathB, qb := norm(b)
	return sa != "" && sa == sb && equalHost(ha, hb) && pa == pb && pathA == pathB && qa == qb
}

func isTransientBrowserFailure(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "launch isolated renderer") ||
		strings.Contains(lower, "shared browser engine unresponsive") ||
		strings.Contains(lower, "browser helper ipc unresponsive")
}

// One reusable helper per Agent, separate from ordinary httpx helper processes.
// Only the random loopback admission token crosses IPC, never Control credentials.
type browserProcess struct {
	probe                bool
	markReady            func()
	mu                   sync.Mutex
	writeMu              sync.Mutex
	cmd                  *exec.Cmd
	stdin                io.WriteCloser
	scanner              *bufio.Scanner
	done                 chan error
	dir                  string
	pending              map[string]chan browserReply
	generation           uint64
	screenshotCandidates map[browserScreenshotTask]browserScreenshotUpload
	uploadedScreenshots  map[string]time.Time
}

func browserCommand(binary string) (*exec.Cmd, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		return nil, err
	}
	return exec.Command(path, "--browser-worker"), nil
}

func (p *browserProcess) start(binary string, resources *resourceSampler) (err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.startLocked(binary, resources)
}

func (p *browserProcess) startLocked(binary string, resources *resourceSampler) (err error) {
	cmd, err := browserCommand(binary)
	if err != nil {
		return err
	}
	if p.probe {
		cmd.Args = []string{cmd.Path, "--probe-worker"}
	}
	dir, err := os.MkdirTemp("", "shen-browser-")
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
	setProcessGroup(cmd)
	cmd.Env = append(httpxEnvironment(dir), "PATH=/usr/local/bin:/usr/bin:/bin")
	cmd.Env = append(cmd.Env, browserEnvironment()...)
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		cmd.Env = append(cmd.Env, "WEB_BROWSER_EXECUTABLE=/usr/local/libexec/shen-browser-chrome")
	}
	cmd.Dir = dir
	cmd.Stderr = &stderrTail{limit: 8192}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return err
	}
	p.cmd, p.stdin, p.dir = cmd, stdin, dir
	p.scanner = bufio.NewScanner(stdout)
	p.scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	p.done = make(chan error, 1)
	p.pending = map[string]chan browserReply{}
	p.generation++
	kind := toolBrowser
	if p.probe {
		kind = toolWebProbe
	}
	release := resources.trackTool(kind, cmd.Process.Pid)
	p.markReady = resources.helperReadiness(cmd.Process.Pid)
	done := p.done
	go func() { err := cmd.Wait(); release(); done <- err }()
	go p.readReplies(p.scanner, p.generation)
	return nil
}

func (p *browserProcess) needsStart() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cmd == nil
}

func (p *browserProcess) run(ctx context.Context, binary string, input webevidence.BrowserRequest, resources *resourceSampler) ([]byte, error) {
	return p.runMultiplexed(ctx, binary, input, resources)
}
func (p *browserProcess) stopIfIdle() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) == 0 {
		p.stopLocked()
	}
}
func (p *browserProcess) stop() { p.mu.Lock(); defer p.mu.Unlock(); p.stopLocked() }
func (p *browserProcess) stopLocked() {
	if p.cmd == nil {
		return
	}
	for id, ch := range p.pending {
		ch <- browserReply{err: errors.New("browser helper stopped")}
		delete(p.pending, id)
	}
	p.generation++
	killProcessGroup(p.cmd.Process)
	p.stdin.Close()
	<-p.done
	os.RemoveAll(p.dir)
	p.cmd = nil
	p.stdin = nil
	p.scanner = nil
}

// Persist hashes for bounded resource bodies, keeping the complete collected
// state and matcher summary. Source bodies have already been consumed in Chrome.
func compactBrowserEvidence(result webevidence.BrowserResult) webevidence.BrowserResult {
	var imageData []byte
	if result.Screenshot != nil {
		copyShot := *result.Screenshot
		result.Screenshot = &copyShot
		imageData = copyShot.PNG
		result.Screenshot.PNG = nil
	}
	result.Attempts = append([]webevidence.Response(nil), result.Attempts...)
	for i := range result.Attempts {
		r := &result.Attempts[i]
		if len(r.Body) > 0 {
			r.Body = nil
			r.BodyStorage = "hash_only"
		}
	}
	raw, _ := json.Marshal(result)
	if len(raw) > 512<<10 {
		for i := range result.Attempts {
			r := &result.Attempts[i]
			r.Headers = nil
			r.HeaderRaw = ""
			r.RequestRaw = ""
			r.TLS = nil
		}
	}
	raw, _ = json.Marshal(result)
	if len(raw) > maxBatchBytes-8192 {
		result.Complete = false
		result.StopReason = "evidence-size-limit"
		// Keep positive names/version and summary; large raw rule diagnostics can be
		// inspected in the frozen CFF via plan digest rather than repeated per page.
		for i := range result.Rules {
			result.Rules[i].Error = ""
		}
		for i := range result.Matches {
			if len(result.Matches[i].Evidence) > 1024 {
				result.Matches[i].Evidence = nil
			}
		}
	}
	if result.Screenshot != nil {
		result.Screenshot.PNG = imageData
	}
	return result
}
