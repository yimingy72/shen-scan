package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	randv2 "math/rand/v2"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"
	"golang.org/x/sync/singleflight"
	"scanplatform/internal/webevidence"
)

const (
	maxBatchItems             = 2000
	maxBatchBytes             = 2 << 20
	maxQueuedResults          = 4096
	maxQueuedResultBytes      = 8 << 20
	maxTaskExecution          = 180 * time.Second
	maxMasscanRatePPS         = 20000
	authorizationSafetyMargin = time.Second
)

const (
	drainNone uint32 = iota
	drainPoolPaused
	drainPermanent
)

type queuedObservation struct {
	committed    chan struct{}
	observation  Observation
	encodedBytes int
}

type activeTask struct {
	browser             bool
	connectionSlots     int
	webHelper           bool
	fingerprintDisabled bool
	typeName            string
	cancel              context.CancelCauseFunc
}

type Config struct {
	ControlURL            string
	JoinToken             string
	CAFile                string
	InstanceID            string
	Hostname              string
	AgentVersion          string
	SessionID             string
	AZ                    string
	Spec                  json.RawMessage
	MaxTasks              int
	MaxServiceTasks       int
	EndpointConcurrency   int
	AllowPrivateTargets   bool
	PortExecutor          string
	MasscanRateLimitPPS   int
	MasscanInterface      string
	MasscanRouterMAC      string
	MetadataURL           string
	HTTPXBinary           string
	HTTPXMaxProcesses     int
	HTTPXThreads          int
	NmapBinary            string
	ServiceProbeUserAgent string
	NucleiBinary          string
	Logger                *slog.Logger
}

type Agent struct {
	cfg                   Config
	client                *Client
	policy                targetPolicy
	log                   *slog.Logger
	portExecutor          string
	endpointSlots         chan struct{}
	httpCredits           *httpSessionCredits
	httpOwners            httpOwnerPool
	httpFetches           httpFetchPool
	httpHelpers           sync.RWMutex
	creditNonce           string
	httpCreditLeadNS      atomic.Int64
	serviceProbes         serviceProbePool
	httpxSlots            chan struct{}
	browser               browserProcess
	browserCapabilityOnce sync.Once
	browserCapabilityMu   sync.Mutex
	browserCapability     webevidence.BrowserCapability
	webProbes             chan *webProbeProcess
	probeRPC              browserProcess
	probeRPCOnce          sync.Once
	browserMaxTasks       int
	probeRPCEnabled       atomic.Bool
	probeSlots            chan struct{}
	fingerprints          fingerprintProcess
	httpTargetMu          sync.Mutex
	httpTargetSlots       map[string]*targetSlots
	resources             *resourceSampler
	activeFingerprints    fingerprintProcess
	passiveWarm           sync.Once
	activeWarm            sync.Once
	ruleSets              *ruleSetCache
	ruleSetFlights        singleflight.Group
	workerID              string
	heartbeatEvery        time.Duration
	flushInterval         time.Duration
	drainState            atomic.Uint32
	uploadQueuedBytes     atomic.Int64
	idleHelpersReclaimed  atomic.Int64
	portStartReserved     atomic.Bool
	mu                    sync.Mutex
	active                map[string]activeTask
	browserColdStartCh    chan struct{}
	smallNodeActiveMatch  chan struct{}
	nextBrowserPoll       time.Time
	startupHTTPClaims     int
	startupPortPolled     bool
	lastTaskType          string
	preferServiceUntil    time.Time
	taskFinished          chan struct{}
	terminationAt         *time.Time
	nucleiResponses       nucleiResponseCache
	nucleiOriginalOnce    sync.Once
	nucleiOriginalOK      bool
	nucleiEngineVersion   string
	nucleiBatchOK         bool
	wg                    sync.WaitGroup
}

func New(cfg Config) (*Agent, error) {
	if cfg.ControlURL == "" || cfg.JoinToken == "" {
		return nil, fmt.Errorf("control URL and join token are required")
	}
	if cfg.InstanceID == "" || cfg.Hostname == "" || cfg.SessionID == "" {
		return nil, fmt.Errorf("instance ID, hostname, and session ID are required")
	}
	if cfg.MaxTasks <= 0 {
		cfg.MaxTasks = 17
	}
	if cfg.MaxServiceTasks <= 0 {
		cfg.MaxServiceTasks = 3
	}
	if cfg.MaxServiceTasks > 6 {
		return nil, fmt.Errorf("service task concurrency must not exceed 6")
	}
	if cfg.EndpointConcurrency <= 0 {
		cfg.EndpointConcurrency = 64
	}
	if cfg.MasscanRateLimitPPS <= 0 {
		cfg.MasscanRateLimitPPS = maxMasscanRatePPS
	}
	if cfg.MasscanRateLimitPPS > maxMasscanRatePPS {
		return nil, fmt.Errorf("masscan rate limit must not exceed %d packets/second", maxMasscanRatePPS)
	}
	if cfg.PortExecutor == "" {
		cfg.PortExecutor = "masscan"
	}
	if cfg.NmapBinary == "" {
		cfg.NmapBinary = "nmap"
	}
	if cfg.ServiceProbeUserAgent == "" {
		cfg.ServiceProbeUserAgent = "scanplatform-service/1"
	}
	if len(cfg.ServiceProbeUserAgent) > 256 || strings.ContainsAny(cfg.ServiceProbeUserAgent, "\r\n\x00") {
		return nil, fmt.Errorf("invalid service probe User-Agent")
	}
	if cfg.NucleiBinary == "" {
		cfg.NucleiBinary = "nuclei"
	}
	if cfg.HTTPXBinary == "" {
		cfg.HTTPXBinary = "httpx"
	}
	if cfg.HTTPXMaxProcesses <= 0 {
		cfg.HTTPXMaxProcesses = 2
	}
	if cfg.HTTPXMaxProcesses > 4 {
		return nil, fmt.Errorf("httpx max processes must not exceed 4")
	}
	if cfg.HTTPXThreads <= 0 {
		cfg.HTTPXThreads = 8
	}
	if cfg.HTTPXThreads > 16 {
		return nil, fmt.Errorf("httpx threads must not exceed 16")
	}
	if cfg.PortExecutor != "masscan" && cfg.PortExecutor != "connect" {
		return nil, fmt.Errorf("unknown port executor %q", cfg.PortExecutor)
	}
	if len(cfg.Spec) == 0 {
		cfg.Spec = json.RawMessage(`{}`)
	}
	var spec map[string]any
	if err := json.Unmarshal(cfg.Spec, &spec); err != nil || spec == nil {
		return nil, fmt.Errorf("agent spec must be a JSON object")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if err := validateMasscanNetwork(&cfg); err != nil {
		return nil, err
	}
	client, err := NewClient(cfg.ControlURL, cfg.JoinToken, cfg.CAFile)
	if err != nil {
		return nil, err
	}
	creditNonce, err := RandomID()
	if err != nil {
		return nil, err
	}
	client.nmapBinary = cfg.NmapBinary
	client.concurrentConnect = cfg.PortExecutor == "connect"
	resources := newResourceSampler()
	webProbes := make(chan *webProbeProcess, cfg.HTTPXMaxProcesses)
	for i := 0; i < cfg.HTTPXMaxProcesses; i++ {
		webProbes <- &webProbeProcess{slot: make(chan struct{}, 1), resources: resources}
	}
	return &Agent{
		cfg: cfg, client: client, policy: newTargetPolicy(cfg.ControlURL, cfg.AllowPrivateTargets),
		log: cfg.Logger, portExecutor: cfg.PortExecutor,
		creditNonce: creditNonce, httpCredits: newHTTPSessionCredits(),
		probeRPC: browserProcess{probe: true}, probeSlots: make(chan struct{}, min(16, cfg.EndpointConcurrency)), webProbes: webProbes, endpointSlots: make(chan struct{}, cfg.EndpointConcurrency), httpxSlots: make(chan struct{}, cfg.HTTPXMaxProcesses), httpTargetSlots: make(map[string]*targetSlots),
		resources: resources, activeFingerprints: fingerprintProcess{slot: make(chan struct{}, 1), resources: resources}, fingerprints: fingerprintProcess{slot: make(chan struct{}, 1), resources: resources}, ruleSets: newRuleSetCache(8), active: make(map[string]activeTask), smallNodeActiveMatch: make(chan struct{}, 1), taskFinished: make(chan struct{}, 1), heartbeatEvery: 10 * time.Second,
	}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go a.resources.run(ctx)
	registered, err := a.register(ctx)
	if err != nil {
		return err
	}
	a.workerID = registered.WorkerID
	a.wg.Add(2)
	go a.maintainHTTPCredits(ctx)
	go a.maintainHTTPOwnership(ctx)
	if registered.HeartbeatSeconds > 0 {
		a.heartbeatEvery = time.Duration(registered.HeartbeatSeconds) * time.Second
	}
	a.log.Info("worker registered", "worker_id", a.workerID, "heartbeat", a.heartbeatEvery)
	go a.heartbeatLoop(ctx, stop)
	if a.cfg.MetadataURL != "" && !strings.EqualFold(a.cfg.MetadataURL, "off") {
		go a.metadataLoop(ctx)
	}

	emptyClaims := 0
	for {
		if ctx.Err() != nil {
			a.cancelAll(context.Cause(ctx))
			a.wg.Wait()
			a.closeSharedHTTPCredits()
			a.stopWebProbes()
			a.probeRPC.stop()
			a.browser.stop()
			a.fingerprints.stop()
			a.activeFingerprints.stop()
			a.httpOwners.mu.Lock()
			for _, owner := range a.httpOwners.ips {
				owner.pinned = false
			}
			a.httpOwners.mu.Unlock()
			ownerCtx, ownerCancel := context.WithTimeout(context.Background(), 3*time.Second)
			a.releaseIdleHTTPOwners(ownerCtx, true)
			ownerCancel()
			if errors.Is(ctx.Err(), context.Canceled) && context.Cause(ctx) == context.Canceled {
				return nil
			}
			return context.Cause(ctx)
		}
		if a.drainState.Load() != drainNone {
			emptyClaims = 0
			select {
			case <-ctx.Done():
			case <-a.taskFinished:
			}
			continue
		}
		task, err := a.claimAvailable(ctx)
		if err != nil {
			emptyClaims = 0
			if ctx.Err() == nil {
				a.log.Warn("claim failed", "error", err)
				timer := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
			continue
		}
		if task != nil {
			emptyClaims = 0
			a.startTask(ctx, *task)
			continue
		}
		emptyClaims++
		timer := time.NewTimer(emptyClaimBackoff(emptyClaims))
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-a.taskFinished:
			emptyClaims = 0
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func emptyClaimBackoff(emptyClaims int) time.Duration {
	delay := 200 * time.Millisecond
	switch {
	case emptyClaims >= 3:
		delay = 800 * time.Millisecond
	case emptyClaims == 2:
		delay = 400 * time.Millisecond
	}
	return delay + randv2.N(delay/2)
}

func (a *Agent) register(ctx context.Context) (RegisterResponse, error) {
	var spec map[string]any
	_ = json.Unmarshal(a.cfg.Spec, &spec)
	if spec == nil {
		spec = make(map[string]any)
	}
	spec["capabilities"] = a.capabilities()
	availability := a.browserAvailability()
	spec["browser_ready"], spec["browser_version"], spec["browser_unavailable_reason"] = availability.Ready, availability.Version, availability.UnavailableReason
	spec["js_dom_runtime"], spec["screenshot_runtime"] = availability.JSDOM, availability.Screenshot
	spec["nuclei_ready"], spec["nuclei_version"] = a.nucleiCapability()
	spec["port_cost_profile"] = a.portCostProfile()
	spec["port_executor"] = a.portExecutor
	spec["http_ownership_version"] = 1
	spec["http_fetch_version"] = 1
	spec["stage_capacity"] = map[string]int{"port": a.portTaskLimit(), "service": a.cfg.MaxServiceTasks, "http": a.httpTaskLimit(), "browser": a.browserTaskLimit(), "poc": 1}
	specJSON, _ := json.Marshal(spec)
	req := RegisterRequest{InstanceID: a.cfg.InstanceID, Hostname: a.cfg.Hostname, AgentVersion: a.cfg.AgentVersion, SessionID: a.cfg.SessionID, AZ: a.cfg.AZ, Spec: specJSON}
	for {
		out, err := a.client.Register(ctx, req)
		if err == nil {
			return out, nil
		}
		a.log.Warn("register failed; retrying", "error", err)
		select {
		case <-ctx.Done():
			return out, context.Cause(ctx)
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *Agent) claim(ctx context.Context, types []string) (*Task, error) {
	portReserved := false
	for _, stage := range types {
		if stage == "port" {
			if a.activeStageCount("port") >= a.portTaskLimit() || !a.canAdmitNativeWork() || !a.portStartReserved.CompareAndSwap(false, true) {
				return nil, nil
			}
			portReserved = true
			defer a.portStartReserved.Store(false)
			break
		}
	}
	requestID, err := RandomID()
	if err != nil {
		return nil, err
	}
	wantsPoC := false
	for _, kind := range types {
		wantsPoC = wantsPoC || kind == "poc"
	}
	original, batch := false, false
	if wantsPoC {
		original, batch = a.supportsNucleiOriginal(), a.supportsNucleiBatch()
	}
	for {
		task, err := a.client.Claim(ctx, a.workerID, a.cfg.SessionID, requestID, types, original, portReserved, batch)
		if err == nil {
			return task, nil
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *Agent) claimAvailable(ctx context.Context) (*Task, error) {
	if a.reclaimIdleHelpers() {
		if err := a.resources.refreshMemory(ctx); err != nil {
			return nil, err
		}
	}
	// Begin one native discovery task before HTTP capability discovery. Further
	// claims retain the bounded HTTP startup wave and the ordinary fair lanes.
	if a.client.pipelineVersion >= 1 && !a.startupPortPolled {
		a.startupPortPolled = true
		for _, types := range a.claimOptions() {
			for _, kind := range types {
				if kind == "port" {
					if task, err := a.claim(ctx, []string{"port"}); task != nil || err != nil {
						return task, err
					}
				}
			}
		}
	}
	if a.canAdmitBrowser() && (a.client.pipelineVersion < 1 || !time.Now().Before(a.nextBrowserPoll)) {
		id, err := RandomID()
		if err != nil {
			return nil, err
		}
		task, err := a.client.claimPhase(ctx, a.workerID, a.cfg.SessionID, id, []string{"http"}, false, "browser")
		if err != nil {
			return nil, err
		}
		if task != nil {
			if a.reclaimIdleFingerprintsForBrowser() && a.resources != nil {
				_ = a.resources.refreshMemory(ctx)
			}
			return task, nil
		}
		a.nextBrowserPoll = time.Now().Add(2*time.Second + randv2.N(500*time.Millisecond))
	}
	options := a.claimOptions()
	startupWave := min(cap(a.probeSlots), max(2, 2*runtime.GOMAXPROCS(0)))
	if a.client.pipelineVersion >= 1 && a.startupHTTPClaims < startupWave {
		// Fill a bounded HTTP I/O wave before the remaining native discovery
		// lanes. If no HTTP work exists, discovery proceeds immediately.
		eligible := false
		for _, types := range options {
			for _, kind := range types {
				eligible = eligible || kind == "http"
			}
		}
		if eligible {
			task, err := a.claim(ctx, []string{"http"})
			if task != nil {
				a.startupHTTPClaims++
				return task, err
			}
			if err != nil {
				return nil, err
			}
			a.startupHTTPClaims = startupWave
		}
	}
	if a.client.pipelineVersion >= 1 && !a.servicePreferred(time.Now()) && len(options) > 1 {
		// Negotiate one fair mixed claim instead of issuing empty stage polls
		// before every assignment. Server-side capacity/quota fences still decide.
		var combined []string
		seen := map[string]bool{}
		for _, kinds := range options {
			for _, kind := range kinds {
				if !seen[kind] {
					seen[kind] = true
					combined = append(combined, kind)
				}
			}
		}
		options = [][]string{combined}
	}
	for i, types := range options {
		if i == len(options)-1 {
			ctx = context.WithValue(ctx, claimWaitKey{}, true)
		}
		task, err := a.claim(ctx, types)
		if err != nil || task != nil {
			return task, err
		}
	}
	return nil, nil
}

func (a *Agent) claimOptions() (options [][]string) {
	defer func() {
		if _, err := exec.LookPath(a.cfg.NmapBinary); err == nil {
			return
		}
		filtered := make([][]string, 0, len(options))
		for _, types := range options {
			kept := make([]string, 0, len(types))
			for _, stage := range types {
				if stage != "service" {
					kept = append(kept, stage)
				}
			}
			if len(kept) > 0 {
				filtered = append(filtered, kept)
			}
		}
		options = filtered
	}()
	if !a.canStartReservedWork() {
		return nil
	}
	heavyReady := a.canAdmitWork()
	ports, fingerprints := a.activeTypeCounts()
	regularLimit, connectionLimit := a.cfg.MaxTasks, a.cfg.EndpointConcurrency
	if a.cfg.MaxTasks > 1 && a.browserAvailability().Ready {
		// One task and its connection budget belong to rendering even while
		// service/http have a large backlog. Memory and PSI guards still apply.
		regularLimit -= max(1, a.activeBrowserCount())
		if a.activeBrowserCount() == 0 {
			connectionLimit -= 3
		}
	}
	if ports+fingerprints >= regularLimit {
		return nil
	}
	if a.cfg.MaxTasks == 1 {
		a.mu.Lock()
		lastTaskType := a.lastTaskType
		a.mu.Unlock()
		if lastTaskType == "port" {
			return [][]string{{"service", "http", "poc"}, {"port"}}
		}
		return [][]string{{"port"}, {"service", "http", "poc"}}
	}
	if ports < a.portTaskLimit() && !a.portStartReserved.Load() && a.canAdmitNativeWork() {
		options = append(options, []string{"port"})
	}
	if fingerprints < a.fingerprintTaskLimit() {
		used, nextHTTP := a.connectionEstimate()
		var types []string
		if a.activeStageCount("service") < a.cfg.MaxServiceTasks && used+2 <= connectionLimit {
			types = append(types, "service")
		}
		if heavyReady && a.activeStageCount("http") < a.httpTaskLimit() && used+nextHTTP <= connectionLimit {
			types = append(types, "http")
		}
		if heavyReady && a.activePoCCount() == 0 && used+4 <= connectionLimit {
			types = append(types, "poc")
		}
		if a.servicePreferred(time.Now()) && len(types) > 0 && types[0] == "service" {
			if _, err := exec.LookPath(a.cfg.NmapBinary); err == nil {
				options = append([][]string{{"service"}}, options...)
				types = types[1:]
			}
		}
		if len(types) > 0 {
			options = append(options, types)
		}
	}
	return options
}

func (a *Agent) activePoCCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, task := range a.active {
		if task.typeName == "poc" {
			count++
		}
	}
	return count
}

func (a *Agent) fingerprintTaskLimit() int {
	if a.cfg.MaxTasks == 1 {
		return 1
	}
	return a.cfg.MaxTasks - 1
}

func (a *Agent) activeTypeCounts() (ports, fingerprints int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, task := range a.active {
		if task.browser {
			continue
		}
		if task.typeName == "port" {
			ports++
		} else {
			fingerprints++
		}
	}
	return ports, fingerprints
}

func (a *Agent) startTask(parent context.Context, task Task) {
	// Startup reservations were checked before claiming. A sibling may start
	// between claim and execution; that is not resource pressure. Recheck the
	// actual memory/PSI/upload/drain gates, not the sibling startup fence.
	// CPU capacity was reserved before the claim; a new sample must not
	// release that already admitted task into a retry loop.
	allowed := a.canStartReservedWork()
	if !allowed {
		a.releaseTask(task, &TaskError{Reason: "worker resource pressure before execution", Retryable: true})
		return
	}
	ctx, cancel := context.WithCancelCause(parent)
	slots, helper := 0, false
	fingerprintDisabled := false
	isBrowser := browserTask(task.Payload)
	if task.Type == "http" && !isBrowser {
		slots, helper = a.httpReservation(task.Payload)
		var options struct {
			WebScanOptions *webevidence.WebScanOptions `json:"web_scan_options"`
		}
		if json.Unmarshal(task.Payload, &options) == nil && options.WebScanOptions != nil {
			fingerprintDisabled = !options.WebScanOptions.Active && !options.WebScanOptions.Passive
		}
	}
	a.mu.Lock()
	if _, exists := a.active[task.ID]; exists {
		a.mu.Unlock()
		cancel(fmt.Errorf("duplicate task claim"))
		return
	}
	a.active[task.ID] = activeTask{typeName: task.Type, cancel: cancel, connectionSlots: slots, webHelper: helper, browser: isBrowser, fingerprintDisabled: fingerprintDisabled}
	a.lastTaskType = task.Type
	a.mu.Unlock()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			a.mu.Lock()
			delete(a.active, task.ID)
			a.mu.Unlock()
			select {
			case a.taskFinished <- struct{}{}:
			default:
			}
		}()
		a.runTask(ctx, cancel, task)
	}()
}

func (a *Agent) runTask(ctx context.Context, cancel context.CancelCauseFunc, task Task) {
	a.log.Info("task started", "task_id", task.ID, "type", task.Type, "attempt", task.AttemptNo)
	if err := initialAuthorizationError(task, time.Now()); err != nil {
		cancel(err)
		a.releaseTask(task, err)
		return
	}
	leaseDone := make(chan struct{})
	go a.renewLoop(ctx, cancel, task, leaseDone)
	executionTimeout, err := taskExecutionTimeout(task.Payload)
	if err == nil {
		executionCtx, stopExecution := context.WithTimeoutCause(ctx, executionTimeout, &TaskError{Reason: fmt.Sprintf("task execution exceeded %s", executionTimeout), Retryable: true, FailureClass: "execution_timeout"})
		err = a.executeAndReport(executionCtx, task)
		if executionCtx.Err() != nil {
			err = context.Cause(executionCtx)
		}
		stopExecution()
	}
	cancel(err)
	<-leaseDone
	if err == nil {
		a.log.Info("task completed", "task_id", task.ID)
		return
	}
	a.releaseTask(task, err)
}

func taskExecutionTimeout(payload json.RawMessage) (time.Duration, error) {
	var limits struct {
		portPayload
		ExecutionTimeoutSeconds int    `json:"execution_timeout_seconds"`
		WebExecutionProfile     string `json:"web_execution_profile"`
	}
	if err := json.Unmarshal(payload, &limits); err != nil {
		return 0, &TaskError{Reason: "invalid task payload: " + err.Error(), Retryable: false}
	}
	if len(limits.Targets) > 0 {
		// Leave result draining outside the exact same inner port deadline.
		return portExecutionTimeout(limits.portPayload) + 30*time.Second, nil
	}
	maximum := maxTaskExecution
	if limits.WebExecutionProfile == "web-full-v2" {
		maximum = 21 * time.Minute
	}
	if limits.ExecutionTimeoutSeconds <= 0 {
		return maximum, nil
	}
	if limits.ExecutionTimeoutSeconds >= int(maximum/time.Second) {
		return maximum, nil
	}
	return minDuration(time.Duration(limits.ExecutionTimeoutSeconds)*time.Second, maximum), nil
}

func (a *Agent) releaseTask(task Task, err error) {
	retryable := true
	failureClass := ""
	var taskErr *TaskError
	if errors.As(err, &taskErr) {
		retryable = taskErr.Retryable
		failureClass = taskErr.FailureClass
	}
	reason := err.Error()
	if len(reason) > 1500 {
		reason = reason[:700] + " ... [truncated] ... " + reason[len(reason)-700:]
	}
	releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer releaseCancel()
	if releaseErr := a.client.Release(releaseCtx, a.workerID, a.cfg.SessionID, task, reason, retryable, failureClass); releaseErr != nil {
		a.log.Warn("task release failed", "task_id", task.ID, "error", releaseErr)
	} else {
		a.log.Warn("task released", "task_id", task.ID, "reason", reason, "retryable", retryable)
	}
}

func (a *Agent) renewLoop(ctx context.Context, cancel context.CancelCauseFunc, task Task, done chan<- struct{}) {
	defer close(done)
	leaseDeadline := localDeadline(task.requestSentAt, task.ServerTime, task.LeaseUntil)
	rateDeadline := localDeadline(task.requestSentAt, task.ServerTime, task.RateUntil)
	renew := time.NewTicker(15 * time.Second)
	check := time.NewTicker(time.Second)
	defer renew.Stop()
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			if err := authorizationError(time.Now(), leaseDeadline, rateDeadline); err != nil {
				cancel(err)
				return
			}
		case <-renew.C:
			renewCtx, renewCancel := context.WithTimeout(ctx, 10*time.Second)
			out, sentAt, err := a.client.Renew(renewCtx, a.workerID, a.cfg.SessionID, task)
			renewCancel()
			if err != nil {
				a.log.Warn("task renew failed", "task_id", task.ID, "error", err)
				continue
			}
			if out.Action != "continue" {
				reason := out.Reason
				if reason == "" {
					reason = "control requested " + out.Action
				}
				cancel(fmt.Errorf("%s", reason))
				return
			}
			leaseDeadline = localDeadline(sentAt, out.ServerTime, out.LeaseUntil)
			rateDeadline = localDeadline(sentAt, out.ServerTime, out.RateUntil)
			if err := authorizationError(time.Now(), leaseDeadline, rateDeadline); err != nil {
				cancel(err)
				return
			}
		}
	}
}

func localDeadline(sentAt, serverTime, deadline time.Time) time.Time {
	if sentAt.IsZero() || serverTime.IsZero() || deadline.IsZero() {
		return time.Time{}
	}
	return sentAt.Add(deadline.Sub(serverTime) - authorizationSafetyMargin)
}

func authorizationError(now, leaseDeadline, rateDeadline time.Time) error {
	if leaseDeadline.IsZero() || rateDeadline.IsZero() {
		return &TaskError{Reason: "task authorization timestamps are missing", Retryable: true}
	}
	if !now.Before(rateDeadline) {
		return &TaskError{Reason: "task rate permission expired", Retryable: true}
	}
	if !now.Before(leaseDeadline) {
		return &TaskError{Reason: "task lease expired", Retryable: true}
	}
	return nil
}

func initialAuthorizationError(task Task, now time.Time) error {
	return authorizationError(now,
		localDeadline(task.requestSentAt, task.ServerTime, task.LeaseUntil),
		localDeadline(task.requestSentAt, task.ServerTime, task.RateUntil))
}

func (a *Agent) executeAndReport(ctx context.Context, task Task) error {
	ctx, stopExecutor := context.WithCancel(ctx)
	executorStopped := make(chan struct{})
	results := make(chan queuedObservation, maxQueuedResults)
	resultBudget := semaphore.NewWeighted(maxQueuedResultBytes)
	execDone := make(chan error, 1)
	// Never report release while a cancelled executor can still send packets.
	defer func(remaining <-chan queuedObservation) {
		stopExecutor()
		<-executorStopped
		for queued := range remaining {
			a.uploadQueuedBytes.Add(-int64(queued.encodedBytes))
		}
	}(results)
	go func() {
		defer close(executorStopped)
		emit := func(obs Observation) error {
			a.retainFingerprintObservation(ctx, task, &obs)
			encoded, err := json.Marshal(obs)
			if err != nil {
				return err
			}
			if len(encoded)+2 > maxBatchBytes-4096 {
				return &TaskError{Reason: "single observation exceeds 2 MiB batch limit", Retryable: false}
			}
			if err := resultBudget.Acquire(ctx, int64(len(encoded))); err != nil {
				return context.Cause(ctx)
			}
			a.uploadQueuedBytes.Add(int64(len(encoded)))
			var committed chan struct{}
			if obs.HTTPProgress != nil {
				committed = make(chan struct{})
			}
			select {
			case results <- queuedObservation{observation: obs, encodedBytes: len(encoded), committed: committed}:
				if committed != nil {
					select {
					case <-committed:
					case <-ctx.Done():
						return context.Cause(ctx)
					}
				}
				return nil
			case <-ctx.Done():
				a.uploadQueuedBytes.Add(-int64(len(encoded)))
				resultBudget.Release(int64(len(encoded)))
				return context.Cause(ctx)
			}
		}
		var err error
		switch task.Type {
		case "port":
			err = a.runPort(ctx, task, emit)
		case "service":
			err = a.runService(ctx, task, emit)
		case "http":
			err = a.runHTTP(ctx, task, emit)
		case "poc":
			err = a.runPoC(ctx, task, emit)
		default:
			err = &TaskError{Reason: "unsupported task type: " + task.Type, Retryable: false}
		}
		close(results)
		execDone <- err
	}()

	return a.drainResults(ctx, task, results, execDone, resultBudget)
}

func (a *Agent) drainResults(ctx context.Context, task Task, results <-chan queuedObservation, execDone <-chan error, resultBudget *semaphore.Weighted) error {
	flushInterval := time.Second
	if task.Type == "port" {
		flushInterval = 100 * time.Millisecond
	}
	if a.flushInterval > 0 {
		flushInterval = a.flushInterval
	}
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	batch := make([]Observation, 0, maxBatchItems)
	batchBytes := 2 // JSON array brackets.
	seq := -1
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		seq++
		items := append([]Observation(nil), batch...)
		for {
			if err := a.client.Batch(ctx, a.workerID, a.cfg.SessionID, task, seq, items); err == nil {
				if task.Type == "port" || task.Type == "service" {
					select {
					case a.taskFinished <- struct{}{}:
					default:
					}
				}
				batch = batch[:0]
				batchBytes = 2
				ticker.Reset(flushInterval)
				select {
				case <-ticker.C:
				default:
				}
				return nil
			} else if invalidReport(err) {
				raw, _ := json.Marshal(items)
				return &TaskError{Reason: fmt.Sprintf("batch_seq=%d items=%d items_sha256=%s rejected: %v", seq, len(items), webevidence.SHA256(raw), err), Retryable: false}
			} else {
				a.log.Warn("batch upload failed; retrying same sequence", "task_id", task.ID, "batch_seq", seq, "error", err)
			}
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-time.After(time.Second):
			}
		}
	}
	var execErr error
	for results != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		var queued queuedObservation
		var ok bool
		// Drain buffered results before acting on a concurrent periodic flush tick
		// so bursts aren't split into tiny partial batches after a slow upload.
		select {
		case queued, ok = <-results:
		default:
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case queued, ok = <-results:
			case <-ticker.C:
				if err := flush(); err != nil {
					return err
				}
				continue
			}
		}
		if !ok {
			results = nil
			execErr = <-execDone
			continue
		}
		a.uploadQueuedBytes.Add(-int64(queued.encodedBytes))
		resultBudget.Release(int64(queued.encodedBytes))
		delimiterBytes := 0
		if len(batch) > 0 {
			delimiterBytes = 1
		}
		if batchBytes+delimiterBytes+queued.encodedBytes > maxBatchBytes-4096 || len(batch) >= maxBatchItems {
			if err := flush(); err != nil {
				return err
			}
			delimiterBytes = 0
		}
		batch = append(batch, queued.observation)
		batchBytes += delimiterBytes + queued.encodedBytes
		if len(batch) >= maxBatchItems || task.Type == "poc" || queued.committed != nil {
			if err := flush(); err != nil {
				return err
			}
			if queued.committed != nil {
				close(queued.committed)
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if execErr != nil {
		return execErr
	}
	for {
		if err := a.client.Complete(ctx, a.workerID, a.cfg.SessionID, task, seq); err == nil {
			if task.Type == "http" && browserTask(task.Payload) {
				a.browser.screenshotUploaded(task)
			}
			return nil
		} else if invalidReport(err) {
			return &TaskError{Reason: fmt.Sprintf("completion last_batch_seq=%d rejected: %v", seq, err), Retryable: false}
		} else {
			a.log.Warn("complete failed; retrying", "task_id", task.ID, "error", err)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(time.Second):
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context, stop context.CancelFunc) {
	ticker := time.NewTicker(a.heartbeatEvery)
	defer ticker.Stop()
	for {
		a.sendHeartbeat(ctx, stop)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context, stop context.CancelFunc) {
	status, current, termination := a.snapshot()
	metrics := a.resources.metrics()
	availability := a.browserAvailability()
	metrics["browser_ready"] = 0
	if availability.Ready {
		metrics["browser_ready"] = 1
	}
	metrics["active_tasks"] = a.activeCount()
	metrics["connection_slots_used"] = a.estimatedConnections()
	metrics["connection_slots_limit"] = a.cfg.EndpointConcurrency
	metrics["upload_queued_bytes"] = a.uploadQueuedBytes.Load()
	metrics["idle_helpers_reclaimed_total"] = a.idleHelpersReclaimed.Load()
	metrics["browser_memory_paused"] = 0
	if available, ok := metrics["mem_available_mib"].(float64); ok && available < browserMinAvailableMiB {
		metrics["browser_memory_paused"] = 1
	}
	metrics["admission_paused"] = 0
	if len(a.claimOptions()) == 0 {
		metrics["admission_paused"] = 1
	}
	nucleiReady, nucleiVersion := a.nucleiCapability()
	hbCtx, cancel := context.WithTimeout(ctx, minDuration(a.heartbeatEvery, 8*time.Second))
	defer cancel()
	out, err := a.client.Heartbeat(hbCtx, HeartbeatRequest{
		WorkerID: a.workerID, SessionID: a.cfg.SessionID, CurrentTaskID: current, Status: status,
		TerminationAt: termination, Metrics: metrics, BrowserStatus: &availability,
		NucleiStatus: &NucleiCapability{Ready: nucleiReady, Version: nucleiVersion},
	})
	if err != nil {
		if ctx.Err() == nil {
			a.log.Warn("heartbeat failed", "error", err)
		}
		return
	}
	a.setServicePreference(out.PreferService, out.PreferenceTTLSeconds, time.Now())
	if len(out.StopTaskIDs) > 0 {
		reason := out.Reason
		if reason == "" {
			reason = "control requested task stop"
		}
		a.cancelTasks(out.StopTaskIDs, fmt.Errorf("%s", reason))
	}
	switch out.Action {
	case "drain":
		if out.Reason == "worker pool disabled" && out.StopDeadline == nil {
			// Only a pool pause is reversible; never downgrade a permanent drain.
			a.drainState.CompareAndSwap(drainNone, drainPoolPaused)
		} else {
			a.setDraining(out.StopDeadline)
		}
	case "continue":
		if out.StopDeadline != nil {
			a.setDraining(out.StopDeadline)
		} else if a.drainState.CompareAndSwap(drainPoolPaused, drainNone) {
			select {
			case a.taskFinished <- struct{}{}:
			default:
			}
		}
	case "stop":
		a.setDraining(out.StopDeadline)
		a.cancelAll(fmt.Errorf("control requested stop: %s", out.Reason))
		stop()
	}
}

func (a *Agent) snapshot() (status, current string, termination *time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.drainState.Load() != drainNone {
		status = "draining"
	} else if len(a.active) > 0 {
		status = "running"
	} else {
		status = "ready"
	}
	for id := range a.active {
		current = id
		break
	}
	if a.terminationAt != nil {
		copied := *a.terminationAt
		termination = &copied
	}
	return
}

func (a *Agent) setDraining(deadline *time.Time) {
	a.drainState.Store(drainPermanent)
	if deadline != nil {
		a.mu.Lock()
		copied := *deadline
		a.terminationAt = &copied
		a.mu.Unlock()
		go func() {
			timer := time.NewTimer(time.Until(copied))
			defer timer.Stop()
			<-timer.C
			a.cancelAll(fmt.Errorf("drain deadline reached"))
		}()
	}
}

func (a *Agent) cancelAll(cause error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, task := range a.active {
		task.cancel(cause)
	}
}

func (a *Agent) cancelTasks(ids []string, cause error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range ids {
		if task, ok := a.active[id]; ok {
			task.cancel(cause)
		}
	}
}

func (a *Agent) activeCount() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.active) }

func (a *Agent) metadataLoop(ctx context.Context) {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	token, tokenUntil := "", time.Time{}
	for {
		if token == "" || time.Now().After(tokenUntil) {
			if next, err := fetchMetadataToken(ctx, client, a.cfg.MetadataURL); err == nil {
				token, tokenUntil = next, time.Now().Add(5*time.Hour)
			}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.MetadataURL, nil)
		if token != "" {
			req.Header.Set("X-aliyun-ecs-metadata-token", token)
		}
		resp, err := client.Do(req)
		if err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				token = ""
			}
			if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(data)) != "" {
				raw := strings.Trim(strings.TrimSpace(string(data)), "\"")
				deadline, parseErr := time.Parse(time.RFC3339, raw)
				if parseErr != nil {
					deadline = time.Now().Add(2 * time.Minute)
				}
				a.log.Warn("instance termination metadata detected; draining", "termination_at", deadline)
				a.setDraining(&deadline)
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func fetchMetadataToken(ctx context.Context, client *http.Client, endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() != "100.100.100.200" {
		return "", fmt.Errorf("not Alibaba ECS metadata")
	}
	u.Path, u.RawQuery, u.Fragment = "/latest/api/token", "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-aliyun-ecs-metadata-token-ttl-seconds", "21600")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("metadata token status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("empty metadata token")
	}
	return token, nil
}

func RandomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *Agent) activeStageCount(stage string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, task := range a.active {
		if task.typeName == stage && !task.browser {
			count++
		}
	}
	return count
}

func (a *Agent) canAdmitWork() bool {
	// Queued HTTP work adds no CPU executor: the fixed helper pools bound it.
	// A busy native sweep must not stop unrelated peers from waiting on I/O.
	return a.canStartReservedWork() && !a.helperStartupPending()
}

func (a *Agent) capabilities() map[string]bool {
	_, nmapErr := exec.LookPath(a.cfg.NmapBinary)
	_, masscanErr := exec.LookPath("masscan")
	return map[string]bool{
		"tcp_port_ranges": true, "nmap_service": nmapErr == nil,
		"masscan":      a.portExecutor == "masscan" && masscanErr == nil,
		"connect_test": a.portExecutor == "connect", "execution_stop_ack": true, "wapp_browser_phase": true,
	}
}

// Estimates are admission weights, not an assertion about exact wire connections.
func (a *Agent) estimatedConnections() int {
	used, _ := a.connectionEstimate()
	return used
}
