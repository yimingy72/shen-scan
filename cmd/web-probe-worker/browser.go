package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/shirou/gopsutil/v4/process"
	"github.com/ysmood/leakless"
	"scanplatform/internal/webevidence"
)

type browserRunInput struct {
	Request    webevidence.ProbeRequest
	Seed       webevidence.Response
	Eval       string
	Screenshot bool
}
type browserBlockedRequest struct {
	Source string `json:"source,omitempty"`
	URL    string `json:"url"`
	Method string `json:"method"`
	Reason string `json:"reason"`
}
type browserRunOutput struct {
	WAF                    *webevidence.WAFEvidence
	Observation            json.RawMessage
	Samples                []json.RawMessage
	Attempts               []webevidence.Response
	ActualSent             int
	Blocked                []browserBlockedRequest
	BlockedCount           int
	Partial                bool
	JSDOMPartial           bool
	CriticalResourceFailed bool
	Error                  string
	BrowserVersion         string
	JSDOMError             string
	Screenshot             *webevidence.BrowserScreenshot
	ResourceTypes          map[string]int
	FinalURL               string
	NotApplicable          bool
	NotApplicableReason    string
	RedirectTarget         string
}
type browserRuntime struct {
	mu             sync.Mutex
	engine         *rod.Browser
	engineCancel   context.CancelCauseFunc
	launcher       *launcher.Launcher
	proxy          *http.Server
	profile        string
	uses           int
	version        string
	backend        string
	proxyDenied    atomic.Int64
	idleTimer      *time.Timer
	idleGeneration uint64
	active         int
	retire         bool
	changed        chan struct{}
}

const (
	browserCDPPort                = 19222
	browserLaunchTimeout          = 25 * time.Second
	browserMaxRequests            = 96
	browserMaxConcurrentResources = 8
	browserMaxDocumentHops        = 5
	browserSettleMinWait          = 150 * time.Millisecond
	browserSettleQuietWait        = 75 * time.Millisecond
)

var controlledBrowser browserRuntime
var errBrowserRuntimeUnavailable = errors.New("browser runtime unavailable")

func closeBrowserRuntime() {
	controlledBrowser.mu.Lock()
	defer controlledBrowser.mu.Unlock()
	controlledBrowser.retire = controlledBrowser.active > 0
	controlledBrowser.close()
	controlledBrowser.signalLocked()
}
func (b *browserRuntime) stopIdleLocked() {
	b.idleGeneration++
	if b.idleTimer != nil {
		b.idleTimer.Stop()
		b.idleTimer = nil
	}
}
func (b *browserRuntime) stopIdle() { b.mu.Lock(); defer b.mu.Unlock(); b.stopIdleLocked() }
func (b *browserRuntime) scheduleIdle(delay time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.scheduleIdleLocked(delay)
}
func (b *browserRuntime) close() {
	b.stopIdleLocked()
	if b.engine != nil {
		_ = b.engine.Timeout(time.Second).Close()
	}
	if b.engineCancel != nil {
		b.engineCancel(errors.New("browser engine stopped"))
		b.engineCancel = nil
	}
	if b.launcher != nil {
		// Launch can fail before starting a process, in which case Rod never
		// closes its exit channel. Waiting on Cleanup then would deadlock.
		if b.launcher.PID() > 0 {
			b.launcher.Kill()
			b.launcher.Cleanup()
		}
	}
	if b.proxy != nil {
		_ = b.proxy.Close()
	}
	if b.profile != "" {
		_ = os.RemoveAll(b.profile)
	}
	b.engine, b.launcher, b.proxy, b.profile, b.uses = nil, nil, nil, "", 0
}
func (b *browserRuntime) start(ctx context.Context) error {
	return b.startBackend(ctx, "chrome")
}

func (b *browserRuntime) startBackend(ctx context.Context, backend string) error {
	if b.engine != nil && b.backend == backend {
		return nil
	}
	b.close()
	// Rod otherwise falls back to resolving an existing browser at a fixed port.
	if !leakless.Support() {
		return errors.New("owned Chromium process launcher unavailable on this platform")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b.proxy = &http.Server{ReadHeaderTimeout: time.Second, MaxHeaderBytes: 32 << 10, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.proxyDenied.Add(1)
		w.Header().Set("Connection", "close")
		http.Error(w, "browser direct egress denied", http.StatusForbidden)
	})}
	denyServer := b.proxy
	go func() { _ = denyServer.Serve(listener) }()
	profileParent := ""
	if runtime.GOOS == "linux" {
		profileParent = "/tmp"
	}
	b.profile, err = os.MkdirTemp(profileParent, "shen-browser-*")
	if err != nil {
		b.close()
		return err
	}
	bin, err := browserIsolatedLauncherFor(ctx, b.profile, backend)
	if err != nil {
		b.close()
		return err
	}
	b.launcher = launcher.New().Bin(bin).UserDataDir(b.profile).Headless(true).Leakless(true).NoSandbox(false).
		Set("remote-debugging-address", "127.0.0.1").Set("remote-debugging-port", fmt.Sprint(browserCDPPort)).
		Proxy("http://"+listener.Addr().String()).Set("proxy-bypass-list", "<-loopback>").
		Set("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1").Set("disable-quic").Set("dns-prefetch-disable").
		Set("force-webrtc-ip-handling-policy", "disable_non_proxied_udp").
		Set("disable-features", "WebTransport,MediaRouter,OptimizationHints,AutofillServerCommunication,CertificateTransparencyComponentUpdater,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeV2ForTypicallySecureUsers").
		Set("disable-background-networking").Set("disable-component-update").Set("disable-extensions").Set("disable-sync").Set("no-pings").
		Set("block-new-web-contents").Set("js-flags", "--max-old-space-size=128").
		Delete("disable-popup-blocking").Delete("disable-site-isolation-trials").Delete("disable-ipc-flooding-protection")
	b.launcher = browserMemoryFlags(b.launcher)
	if backend == "headless-shell" {
		b.launcher = browserShellMemoryFlags(b.launcher)
	}
	// Launcher lifetime is independent from entries; startup itself remains bounded.
	launchCtx, cancel := context.WithTimeout(ctx, browserLaunchTimeout)
	defer cancel()
	// Rod's Context bounds startup discovery; keep PID ownership synchronous
	// rather than racing Launch's PID write with a timeout goroutine's Kill.
	endpoint, launchErr := b.launcher.Context(launchCtx).Launch()
	if launchErr != nil {
		b.close()
		return fmt.Errorf("launch isolated renderer: %w", launchErr)
	}
	client, err := connectBrowserCDP(launchCtx, endpoint)
	if err != nil {
		b.close()
		return err
	}
	engineCtx, engineCancel := context.WithCancelCause(context.Background())
	b.engineCancel = engineCancel
	engine := rod.New().Context(engineCtx).Client(client).NoDefaultDevice()
	if err = engine.Connect(); err != nil {
		b.close()
		return err
	}
	b.engine = engine
	if backend == "headless-shell" {
		if err = closeBrowserStartupPages(b.engine.Context(launchCtx)); err != nil {
			b.close()
			return err
		}
	}
	version, err := (proto.BrowserGetVersion{}).Call(b.engine.Context(launchCtx))
	if err != nil {
		b.close()
		return err
	}
	b.backend = backend
	b.version = version.Product
	if backend == "obscura" {
		// Upstream CDP impersonates Chrome/145; record the pinned real engine.
		b.version = obscuraVersion
	}
	return nil
}

func runBrowser(parent context.Context, input browserRunInput) (output browserRunOutput, err error) {
	target, parseErr := validateBrowserTarget(input.Request)
	if parseErr != nil {
		return output, parseErr
	}
	host, sni, identityErr := browserFixedIdentity(input.Request, target)
	if identityErr != nil {
		return output, identityErr
	}
	if input.Eval == "" && !input.Screenshot {
		return output, errors.New("browser requires fixed URL and observation plan")
	}
	backend, configErr := screenshotBackend(input.Screenshot)
	if configErr != nil {
		return output, configErr
	}
	seedOK := validBrowserSeed(input.Seed, target)
	if input.Request.MaxRequests < 0 || (input.Request.MaxRequests == 0 && !seedOK) {
		return output, errors.New("browser request budget exhausted")
	}
	if seedOK {
		output.WAF = webevidence.DetectWAF(input.Seed)
		if reason := webevidence.RenderSkipReason(input.Seed); reason != "" {
			output.NotApplicable = true
			output.NotApplicableReason = reason
			return output, nil
		}
		if dest, isRedirect, sameOrig := classifyBrowserRedirect(target, input.Seed.StatusCode, input.Seed.Headers); isRedirect && !sameOrig {
			output.NotApplicable = true
			output.NotApplicableReason = "cross-origin-redirect"
			if len(strings.TrimSpace(input.Seed.Headers.Get("Location"))) > 4096 {
				output.NotApplicableReason = "redirect-target-limit"
			}
			if next, _ := url.Parse(dest); next != nil && target.Scheme == "https" && next.Scheme == "http" {
				output.NotApplicableReason = "tls-downgrade-blocked"
			}
			output.RedirectTarget = dest
			if input.Screenshot {
				output.Screenshot = &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "not_applicable", StopReason: output.NotApplicableReason + ": " + dest}}
			}
			return output, nil
		}
	}
	timeout := 10 * time.Second
	if input.Screenshot {
		timeout = 25 * time.Second
	}
	if requested := time.Duration(input.Request.EntryTimeoutMillis) * time.Millisecond; requested > 0 && requested < timeout {
		timeout = requested
	}
	// Pool admission has only the immutable caller/task deadline. The page's
	// execution budget begins after it has a renderer lease.
	lease, acquireErr := controlledBrowser.acquire(parent, backend)
	if acquireErr != nil {
		return output, fmt.Errorf("%w: %w", errBrowserRuntimeUnavailable, acquireErr)
	}
	defer lease.release(false)
	pageCtx, stopPage := context.WithTimeout(parent, timeout)
	defer stopPage()
	ctx, cancelCause := context.WithCancelCause(pageCtx)
	cancel := func() { cancelCause(context.Canceled) }
	defer cancel()
	stopEngineWatch := context.AfterFunc(lease.engine.GetContext(), func() {
		cancelCause(context.Cause(lease.engine.GetContext()))
	})
	defer stopEngineWatch()
	finishedWork := false
	defer func() {
		if !finishedWork && ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		if err != nil {
			output.Partial = true
			output.Error = err.Error()
			if output.Screenshot != nil && output.Screenshot.State == "complete" && len(output.Screenshot.PNG) == 0 {
				output.Screenshot.State = "partial"
				output.Screenshot.Error = err.Error()
				output.Screenshot.StopReason = "screenshot-incomplete"
			}
		}
	}()
	b := &controlledBrowser
	output.BrowserVersion = lease.version
	deniedBefore := b.proxyDenied.Load()
	isolated, err := lease.engine.Context(ctx).Incognito()
	if err != nil {
		lease.checkHealth()
		return output, err
	}
	var page *rod.Page
	defer func() {
		if closeErr := closeBrowserPage(page, isolated); closeErr != nil {
			lease.checkHealth()
			if err == nil {
				err = closeErr
			}
		}
	}()
	page, err = isolated.Page(proto.TargetCreateTarget{})
	if err != nil {
		return output, err
	}
	// Chrome canonicalizes default ports, an empty path and hostname case.
	// Ask its native URL parser once while this isolated page is still blank;
	// keep the original target untouched for all Go authorization/HTTP identity.
	canonical, err := page.Eval(`value => new URL(value).href`, target.String())
	if err != nil {
		return output, err
	}
	navigationURL := canonical.Value.Str()
	parsedNav, navParseErr := url.Parse(navigationURL)
	if len(navigationURL) == 0 || len(navigationURL) > 4096 || navParseErr != nil || parsedNav.Scheme == "" || parsedNav.Host == "" {
		return output, errors.New("invalid browser navigation URL")
	}
	expectedOrigin := browserOrigins(parsedNav)
	if input.Screenshot {
		if err = (proto.EmulationSetScrollbarsHidden{Hidden: true}).Call(page); err != nil {
			return output, err
		}
	}
	if err = page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{Width: screenshotWidth, Height: screenshotHeight, DeviceScaleFactor: 1, Mobile: false}); err != nil {
		return output, err
	}
	// Obscura 0.2.8 has only a no-op ServiceWorkerContainer stub and rejects
	// this CDP method. Chrome needs the explicit bypass for seeded responses.
	if backend != "obscura" {
		if err = (proto.NetworkSetBypassServiceWorker{Bypass: true}).Call(page); err != nil {
			return output, err
		}
	}
	if err = (proto.BrowserSetDownloadBehavior{Behavior: proto.BrowserSetDownloadBehaviorBehaviorDeny, BrowserContextID: isolated.BrowserContextID}).Call(isolated); err != nil {
		return output, err
	}
	budget := input.Request.MaxRequests
	if budget > browserMaxRequests {
		budget = browserMaxRequests
	}
	input.Request.MaxRequests = budget
	input.Request.AlternateScheme = false
	requestCtx, cancelRequests := context.WithCancel(ctx)
	defer cancelRequests()
	capture := &browserCapture{ctx: requestCtx, input: input.Request, target: target, timeout: timeout, host: host, httpsLocked: target.Scheme == "https"}
	transport := capture.transport(sni)
	bounded := capture.wrap(transport)
	defer transport.CloseIdleConnections()
	defer func() {
		capture.mu.Lock()
		output.Attempts = append([]webevidence.Response(nil), capture.attempts...)
		output.ActualSent = int(capture.actualSent.Load())
		capture.mu.Unlock()
	}()
	if !seedOK {
		if budget <= 0 {
			return output, errors.New("browser request budget exhausted")
		}
		request, requestErr := http.NewRequestWithContext(withBrowserPrimaryDocument(requestCtx), http.MethodGet, target.String(), nil)
		if requestErr != nil {
			return output, requestErr
		}
		request.Host = host
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("User-Agent", "shen-scan/3")
		response, fetchErr := bounded.RoundTrip(request)
		if fetchErr != nil {
			return output, fetchErr
		}
		response.Body.Close()
		capture.mu.Lock()
		input.Seed = capture.attempts[len(capture.attempts)-1]
		capture.mu.Unlock()
		if input.Seed.Completeness != "full" || input.Seed.StatusCode < 200 || input.Seed.StatusCode >= 600 || (input.Seed.DecodedBytes > 0 && len(input.Seed.Body) == 0) {
			return output, errors.New("browser primary recollection incomplete or unsupported status")
		}
	}
	output.WAF = webevidence.DetectWAF(input.Seed)
	if reason := webevidence.RenderSkipReason(input.Seed); reason != "" {
		output.NotApplicable = true
		output.NotApplicableReason = reason
		return output, nil
	}
	// Resolve initial HTTP redirects in the controlled Go lane. Obscura cannot
	// follow fulfilled 3xx responses; both engines receive the actual final URL.
	var navigationFragment string
	for hops := 0; ; hops++ {
		from, _ := url.Parse(input.Seed.URL)
		dest, redirect, allowed := classifyBrowserRedirect(from, input.Seed.StatusCode, input.Seed.Headers)
		if !redirect {
			break
		}
		next, _ := url.Parse(dest)
		reason := capture.authorize(next)
		if !allowed || reason != "" {
			output.NotApplicable, output.NotApplicableReason, output.RedirectTarget = true, "cross-origin-redirect", dest
			if len(strings.TrimSpace(input.Seed.Headers.Get("Location"))) > 4096 {
				output.NotApplicableReason = "redirect-target-limit"
			}
			if reason == "tls_downgrade_blocked" {
				output.NotApplicableReason = "tls-downgrade-blocked"
			}
			return output, nil
		}
		if hops >= browserMaxDocumentHops {
			output.Partial = true
			output.BlockedCount++
			output.Blocked = append(output.Blocked, browserBlockedRequest{URL: dest, Method: http.MethodGet, Reason: "document_redirect_limit"})
			return output, errors.New("document_redirect_limit")
		}
		if strings.Contains(input.Seed.Headers.Get("Location"), "#") {
			navigationFragment = next.Fragment
		}
		requestURL := *next
		requestURL.Fragment, requestURL.RawFragment = "", ""
		request, requestErr := http.NewRequestWithContext(withBrowserPrimaryDocument(requestCtx), http.MethodGet, requestURL.String(), nil)
		if requestErr != nil {
			return output, requestErr
		}
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("User-Agent", "shen-scan/3")
		response, fetchErr := bounded.RoundTrip(request)
		if fetchErr != nil {
			return output, fetchErr
		}
		response.Body.Close()
		capture.mu.Lock()
		input.Seed = capture.attempts[len(capture.attempts)-1]
		capture.mu.Unlock()
		if input.Seed.Completeness != "full" || (input.Seed.DecodedBytes > 0 && len(input.Seed.Body) == 0) {
			return output, errors.New("browser redirect response incomplete")
		}
	}
	output.WAF = webevidence.DetectWAF(input.Seed)
	if reason := webevidence.RenderSkipReason(input.Seed); reason != "" {
		output.NotApplicable, output.NotApplicableReason = true, reason
		return output, nil
	}
	seedBody := input.Seed.Body
	var wafBlockedRequests []browserBlockedRequest
	if output.WAF != nil {
		seedBody, wafBlockedRequests, err = browserStaticWAFBody(seedBody, target)
		if err != nil {
			return output, fmt.Errorf("WAF static rendering: %w", err)
		}
	}
	documentURL, _ := url.Parse(input.Seed.URL)
	documentURL.Fragment = navigationFragment
	canonical, err = page.Eval(`value => new URL(value).href`, documentURL.String())
	if err != nil {
		return output, err
	}
	navigationURL = canonical.Value.Str()
	navigationRequestURL := strings.SplitN(navigationURL, "#", 2)[0]

	if !input.Screenshot && !webevidence.BrowserApplicable(input.Seed) {
		return output, errors.New("browser seed is not HTML")
	}
	var stateMu sync.Mutex
	var requests sync.WaitGroup
	var inFlight atomic.Int32
	seeded, closed := false, false
	var mainFrameID proto.PageFrameID
	networkResources := map[proto.NetworkRequestID]*proto.FetchRequestPaused{}
	failedRequests := map[proto.NetworkRequestID]bool{}
	documentHops := 0
	resourceGate := newBrowserResourceGate(browserMaxConcurrentResources, browserMaxConcurrentResources-2)
	stopGateWatch := context.AfterFunc(requestCtx, resourceGate.wakeAll)
	defer stopGateWatch()
	nonce := make([]byte, 8)
	if _, err = rand.Read(nonce); err != nil {
		return output, err
	}
	binding := "__shenBrowserBlocked_" + hex.EncodeToString(nonce)
	block := func(u, method, reason string, source ...string) {
		stateMu.Lock()
		defer stateMu.Unlock()
		if len(u) > 4096 {
			u = u[:4096]
			reason = "URL truncated; " + reason
		}
		if len(reason) > 512 {
			reason = reason[:512]
		}
		output.BlockedCount++
		if len(output.Blocked) < 64 {
			item := browserBlockedRequest{URL: u, Method: method, Reason: reason}
			if len(source) > 0 {
				item.Source = source[0]
			}
			output.Blocked = append(output.Blocked, item)
		}
		output.Partial = true
	}
	for _, denied := range wafBlockedRequests {
		block(denied.URL, denied.Method, denied.Reason, denied.Source)
	}
	resourceFailure := func(e *proto.FetchRequestPaused, reason string) {
		block(e.Request.URL, e.Request.Method, reason, string(e.ResourceType))
		u, _ := url.Parse(e.Request.URL)
		if isFaviconResource(u, e.ResourceType) {
			return
		}
		stateMu.Lock()
		defer stateMu.Unlock()
		mainDocument := e.ResourceType == proto.NetworkResourceTypeDocument && (mainFrameID == "" || e.FrameID == mainFrameID)
		if mainDocument || webevidence.BrowserURLAllowed(target, u) && browserCriticalResource(e.ResourceType) {
			output.JSDOMPartial = true
			// Script/XHR failures affect JS coverage. Pixel quality is judged
			// independently; a small failed script need not spoil a painted page.
			if mainDocument || e.ResourceType == proto.NetworkResourceTypeStylesheet {
				output.CriticalResourceFailed = true
			}
		}
	}
	failWithReason := func(e *proto.FetchRequestPaused, reason string, cdpReason proto.NetworkErrorReason) {
		if e.NetworkID != "" {
			stateMu.Lock()
			failedRequests[e.NetworkID] = true
			stateMu.Unlock()
		}
		resourceFailure(e, reason)
		_ = (proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: cdpReason}).Call(page)
	}
	fail := func(e *proto.FetchRequestPaused, reason string) {
		failWithReason(e, reason, proto.NetworkErrorReasonBlockedByClient)
	}
	failSilent := func(e *proto.FetchRequestPaused) {
		if e.NetworkID != "" {
			stateMu.Lock()
			failedRequests[e.NetworkID] = true
			stateMu.Unlock()
		}
		_ = (proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(page)
	}
	// Enable Fetch before EachEvent so Rod never restores it to disabled. A
	// canceled listener must not release paused requests to native transport;
	// interception stays installed until this isolated context is destroyed.
	if err = (proto.FetchEnable{Patterns: []*proto.FetchRequestPattern{{URLPattern: "*"}}}).Call(page); err != nil {
		return output, err
	}
	eventCtx, endEvents := context.WithCancel(ctx)
	defer endEvents()
	wait := page.Context(eventCtx).EachEvent(func(e *proto.FetchRequestPaused) {
		stateMu.Lock()
		if closed {
			stateMu.Unlock()
			return
		}
		if output.ResourceTypes == nil {
			output.ResourceTypes = map[string]int{}
		}
		output.ResourceTypes[string(e.ResourceType)]++
		if e.NetworkID != "" {
			networkResources[e.NetworkID] = e
		}
		requests.Add(1)
		inFlight.Add(1)
		stateMu.Unlock()
		priority := browserResourcePriority(e)
		go func() {
			defer requests.Done()
			defer inFlight.Add(-1)
			if !resourceGate.acquire(requestCtx, priority) {
				return
			}
			defer resourceGate.release(priority)
			stateMu.Lock()
			isClosed := closed
			stateMu.Unlock()
			if isClosed {
				return
			}
			if len(e.Request.URL) > 4096 {
				fail(e, "request_url_limit")
				return
			}
			u, parseErr := url.Parse(e.Request.URL)
			if parseErr != nil {
				fail(e, "outside_fixed_origin")
				return
			}
			if reason := capture.authorize(u); reason != "" {
				fail(e, reason)
				return
			}
			if e.Request.Method != http.MethodGet && e.Request.Method != http.MethodHead && e.Request.Method != http.MethodOptions {
				fail(e, "method_blocked")
				return
			}
			isDocument := e.ResourceType == proto.NetworkResourceTypeDocument
			stateMu.Lock()
			seed := !seeded && isDocument && (sameBrowserRequestURL(e.Request.URL, navigationRequestURL) || sameBrowserRequestURL(e.Request.URL, navigationURL)) && e.Request.Method == http.MethodGet
			if seed {
				seeded = true
				mainFrameID = e.FrameID
			}
			hopAllowed := false
			hopBlockReason := ""
			if !seed && isDocument {
				switch {
				case e.Request.Method != http.MethodGet:
					hopBlockReason = "document_method_blocked"
				case mainFrameID != "" && e.FrameID != "" && e.FrameID != mainFrameID:
					hopBlockReason = "subframe_document_blocked"
				case documentHops >= browserMaxDocumentHops:
					hopBlockReason = "document_redirect_limit"
				default:
					documentHops++
					hopAllowed = true
				}
			}
			stateMu.Unlock()
			if seed {
				stateMu.Lock()
				wafSeed := output.WAF != nil
				stateMu.Unlock()
				if fulfillErr := browserFulfill(page, e, input.Seed.StatusCode, browserEvidenceHeaders(input.Seed.Headers, wafSeed), seedBody, true); fulfillErr != nil {
					resourceFailure(e, "seed_fulfill_failed: "+fulfillErr.Error())
				}
				return
			}
			stateMu.Lock()
			wafBlocked := output.WAF != nil
			stateMu.Unlock()
			if wafBlocked && (isDocument || e.ResourceType == proto.NetworkResourceTypeScript || e.ResourceType == proto.NetworkResourceTypeXHR || e.ResourceType == proto.NetworkResourceTypeFetch) {
				fail(e, "waf_evidence_only")
				return
			}
			if isDocument {
				if !hopAllowed {
					fail(e, hopBlockReason)
					return
				}
			} else {
				switch e.ResourceType {
				case proto.NetworkResourceTypeScript, proto.NetworkResourceTypeXHR, proto.NetworkResourceTypeFetch:
				case proto.NetworkResourceTypeStylesheet:
				case proto.NetworkResourceTypeImage, proto.NetworkResourceTypeFont, proto.NetworkResourceTypeOther,
					proto.NetworkResourceTypeManifest, proto.NetworkResourceTypeMedia, proto.NetworkResourceTypeTextTrack,
					proto.NetworkResourceTypePrefetch:
				case proto.NetworkResourceTypeEventSource, proto.NetworkResourceTypePing, proto.NetworkResourceTypeCSPViolationReport:
					// Streaming SSE cannot be buffered with io.ReadAll; beacons/reports are non-render telemetry.
					failSilent(e)
					return
				default:
					fail(e, "resource_type_blocked: "+string(e.ResourceType))
					return
				}
				if budget == 0 {
					// Seed-only render when cumulative HTTP request budget was exhausted.
					failSilent(e)
					return
				}
			}
			maxBody := browserSubresourceBodyLimit(e.ResourceType)
			if isDocument {
				maxBody = webevidence.MaxBody
			}
			request, requestErr := http.NewRequestWithContext(withBrowserResponseMaxBytes(requestCtx, maxBody), e.Request.Method, u.String(), nil)
			if requestErr != nil {
				fail(e, "invalid_request")
				return
			}
			headerBytes := 0
			for key, value := range e.Request.Headers {
				headerBytes += len(key) + len(value.String())
			}
			if headerBytes > 32<<10 {
				fail(e, "request_header_limit")
				return
			}
			for key, value := range e.Request.Headers {
				if !strings.EqualFold(key, "Host") && !strings.EqualFold(key, "Content-Length") {
					request.Header.Set(key, value.String())
				}
			}
			request.Host = host
			request.Header.Set("Accept-Encoding", "identity")
			request.Header.Set("User-Agent", "shen-scan/3")
			response, fetchErr := bounded.RoundTrip(request)
			if fetchErr != nil {
				if !isDocument && strings.Contains(fetchErr.Error(), "explicit HTTP request budget exhausted") {
					failSilent(e)
					return
				}
				failWithReason(e, "controlled_fetch_failed: "+fetchErr.Error(), proto.NetworkErrorReasonFailed)
				return
			}
			defer response.Body.Close()
			if response.StatusCode >= 400 && (isDocument || response.StatusCode >= 500) {
				resourceFailure(e, fmt.Sprintf("resource_http_status_%d", response.StatusCode))
			}
			// The pinned Obscura engine does not follow fulfilled subresource or
			// document redirects. Fail before handing it a redirect body as valid.
			if backend == "obscura" && response.StatusCode >= 300 && response.StatusCode < 400 && response.Header.Get("Location") != "" {
				if isDocument {
					fail(e, "obscura_document_redirect_unsupported")
				} else {
					fail(e, "obscura_subresource_redirect_unsupported")
				}
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, int64(maxBody)+1))
			if readErr != nil || len(body) > maxBody {
				failWithReason(e, "incomplete_resource", proto.NetworkErrorReasonFailed)
				return
			}
			if ab, ok := response.Body.(*browserAttemptBody); ok && ab.completeness != "full" {
				failWithReason(e, "incomplete_resource", proto.NetworkErrorReasonFailed)
				return
			}
			if isDocument {
				waf := webevidence.DetectWAF(webevidence.Response{URL: u.String(), StatusCode: response.StatusCode, Headers: response.Header, Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body), Completeness: "full", BodyStorage: "inline"})
				if waf != nil {
					stateMu.Lock()
					output.WAF = waf
					stateMu.Unlock()
					wafBlocked = true
				}
			}
			if isDocument && wafBlocked {
				var denied []browserBlockedRequest
				body, denied, readErr = browserStaticWAFBody(body, u)
				if readErr != nil {
					fail(e, "waf_static_render_failed")
					return
				}
				for _, item := range denied {
					block(item.URL, item.Method, item.Reason, item.Source)
				}
			}
			if fulfillErr := browserFulfill(page, e, response.StatusCode, browserEvidenceHeaders(response.Header, isDocument && wafBlocked), body, isDocument); fulfillErr != nil {
				resourceFailure(e, "resource_fulfill_failed: "+fulfillErr.Error())
			}
		}()
	}, func(e *proto.NetworkLoadingFailed) {
		// Include renderer-side module failures (e.g. invalid MIME, a dropped
		// Fetch resolver or graph cancellation), not just Go transport errors.
		stateMu.Lock()
		request := networkResources[e.RequestID]
		alreadyFailed := failedRequests[e.RequestID]
		stateMu.Unlock()
		if request != nil && !e.Canceled && !alreadyFailed {
			if strings.Contains(e.ErrorText, "ERR_ABORTED") && request.ResourceType != proto.NetworkResourceTypeDocument {
				return
			}
			resourceFailure(request, "renderer_resource_failed: "+e.ErrorText)
		}
	}, func(e *proto.RuntimeExceptionThrown) {
		// This page-scoped event also covers engines that do not dispatch
		// window.error for uncaught classic script exceptions.
		u, reason := "", "renderer_script_exception"
		if details := e.ExceptionDetails; details != nil {
			u = details.URL
			reason += ": " + details.Text
			if details.Exception != nil && details.Exception.Description != "" {
				reason += ": " + details.Exception.Description
			}
		}
		block(u, "", reason)
		stateMu.Lock()
		output.JSDOMPartial = true
		stateMu.Unlock()
	}, func(e *proto.RuntimeBindingCalled) {
		if e.Name == binding {
			var attempt browserBlockedRequest
			if json.Unmarshal([]byte(e.Payload), &attempt) == nil {
				block(attempt.URL, attempt.Method, attempt.Reason)
				u, _ := url.Parse(attempt.URL)
				if webevidence.BrowserURLAllowed(target, u) && !strings.HasPrefix(attempt.Reason, "csp_blocked:") {
					stateMu.Lock()
					output.JSDOMPartial = true
					stateMu.Unlock()
				}
			}
		}
	}, func(e *proto.PageJavascriptDialogOpening) {
		block(e.URL, "", "javascript_dialog_blocked")
		_ = (proto.PageHandleJavaScriptDialog{Accept: false}).Call(page)
	}, func(e *proto.NetworkWebSocketCreated) { block(e.URL, "GET", "websocket_blocked_by_deny_proxy") }, func(e *proto.NetworkWebTransportCreated) { block(e.URL, "CONNECT", "webtransport_disabled") })
	eventsDone := make(chan struct{})
	go func() { defer close(eventsDone); wait() }()
	extraTargetsDone := make(chan struct{})
	extraTargets := isolated.Context(eventCtx).EachEvent(func(e *proto.TargetTargetCreated) {
		if e.TargetInfo.BrowserContextID == isolated.BrowserContextID && e.TargetInfo.TargetID != page.TargetID {
			block(e.TargetInfo.URL, "", "extra_target_blocked: "+string(e.TargetInfo.Type))
			_, _ = (proto.TargetCloseTarget{TargetID: e.TargetInfo.TargetID}).Call(isolated)
		}
	})
	go func() { defer close(extraTargetsDone); extraTargets() }()
	defer func() { endEvents(); <-extraTargetsDone }()
	if err = (proto.RuntimeAddBinding{Name: binding}).Call(page); err != nil {
		return output, err
	}
	injection := fmt.Sprintf(`(() => {
 const report=globalThis[%q];delete globalThis[%q];
 const blocked=(url,reason)=>report(JSON.stringify({url:String(url||location.href),method:'',reason}));
 addEventListener('securitypolicyviolation',e=>blocked(e.blockedURI,'csp_blocked: '+e.violatedDirective));
 addEventListener('error',e=>{if(e.target===window||e.target?.tagName==='SCRIPT') blocked(e.filename||e.target?.src,'script_load_or_execution_failed');},true);
 addEventListener('unhandledrejection',()=>blocked(location.href,'unhandled_promise_rejection'));
 Object.defineProperty(window,'open',{value:function(url){blocked(url,'popup_blocked');return null;},writable:false,configurable:false});
 for(const name of ['Worker','SharedWorker','WebTransport','RTCPeerConnection','webkitRTCPeerConnection']) {
  if(name in globalThis) Object.defineProperty(globalThis,name,{value:function(url){blocked(url,name+'_blocked');throw new DOMException('Disabled in bounded fingerprint context','NotAllowedError');},writable:false,configurable:false});
 }
})()`, binding, binding)
	if _, err = page.EvalOnNewDocument(injection); err != nil {
		return output, err
	}
	defer func() {
		// The observation window has ended. Stop accepting requests before
		// waiting, so Wait cannot race another Add. Existing admitted work gets
		// a short grace window; cancellation never waits out that grace.
		stateMu.Lock()
		closed = true
		stateMu.Unlock()
		// Fetch remains enabled even when the event context ends. Drain only
		// already admitted requests; cancel target fetches before touching ctx.
		finished, drained := drainBrowserRequests(ctx, &requests, 150*time.Millisecond)
		cancelRequests()
		if !drained {
			select {
			case <-finished:
				drained = true
			case <-ctx.Done():
			case <-time.After(350 * time.Millisecond):
			}
		}
		if !drained {
			block("browser://request-drain", "", "controlled request drain deadline exceeded")
			cancel() // unblock pending CDP calls as well as target HTTP sockets
		}
		<-finished
		endEvents()
		<-eventsDone
		capture.mu.Lock()
		output.Attempts = append([]webevidence.Response(nil), capture.attempts...)
		capture.mu.Unlock()
		if b.proxyDenied.Load() > deniedBefore {
			block("browser://background-network", "", "direct_egress_denied")
		}
		if output.CriticalResourceFailed && output.Screenshot != nil && output.Screenshot.State == "complete" {
			output.Screenshot.State = "partial"
			output.Screenshot.Error = "critical same-origin resources were blocked or incomplete"
			output.Screenshot.StopReason = "critical-resource-failed"
		}
	}()
	if err = page.Navigate(navigationURL); err != nil {
		return output, err
	}
	// Sample 0 runs at DOMContentLoaded; Sample 1 and Screenshot run after a
	// bounded SPA settle window (load + same-origin in-flight convergence + paint).
	waitDOMReadyJS := `if(document.readyState==='loading') await new Promise(resolve=>document.addEventListener('DOMContentLoaded',resolve,{once:true}));`
	stateMu.Lock()
	wafAtNavigation := output.WAF != nil
	stateMu.Unlock()
	if wafAtNavigation {
		// Wait only for this document to parse, never for a challenge to resolve.
		_, _, _ = evalBrowserSample(ctx, page, waitDOMReadyJS, capture.origins(expectedOrigin), `() => null`)
	}
	resourcesReady := true
	if input.Eval != "" {
		href, raw, evalErr := evalBrowserSample(ctx, page, waitDOMReadyJS, capture.origins(expectedOrigin), input.Eval)
		if evalErr != nil {
			output.JSDOMError = evalErr.Error()
		} else if len(raw) > 2<<20 {
			output.JSDOMError = "browser observation exceeds limit"
		} else {
			output.FinalURL = href
			output.Observation = json.RawMessage(raw)
			output.Samples = append(output.Samples, json.RawMessage(raw))
			stateMu.Lock()
			wafBlocked := output.WAF != nil
			stateMu.Unlock()
			if !wafBlocked {
				resourcesReady = waitBrowserSettle(ctx, page, &inFlight, browserSettleMinimum(input.Seed))
			}
			href2, raw2, evalErr2 := evalBrowserSample(ctx, page, "", capture.origins(expectedOrigin), input.Eval)
			if evalErr2 != nil {
				output.JSDOMError = evalErr2.Error()
			} else if len(raw2) > 2<<20 {
				output.JSDOMError = "browser observation exceeds limit"
			} else {
				output.FinalURL = href2
				output.Observation = json.RawMessage(raw2)
				output.Samples = append(output.Samples, json.RawMessage(raw2))
			}
		}
	} else if input.Screenshot {
		stateMu.Lock()
		wafBlocked := output.WAF != nil
		stateMu.Unlock()
		if !wafBlocked {
			resourcesReady = waitBrowserSettle(ctx, page, &inFlight, browserSettleMinimum(input.Seed))
		}
	}
	if input.Screenshot {
		href, originErr := verifyBrowserOrigin(ctx, page, capture.origins(expectedOrigin))
		if originErr != nil {
			output.FinalURL = ""
			output.Screenshot = &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "failed", Error: originErr.Error(), StopReason: "screenshot-origin-error"}}
			if output.JSDOMError == "" {
				output.JSDOMError = originErr.Error()
			}
		} else {
			var retried bool
			output.Screenshot, retried = browserCaptureReadyScreenshot(ctx, page, backend, &inFlight)
			// Confirm the document on both sides of capture. A navigation during
			// the image command cannot lend its URL to another page's pixels.
			// If an SPA finishes a same-origin route transition mid-capture,
			// allow one bounded settle + recapture on the settled document.
			after, verifyErr := verifyBrowserOrigin(ctx, page, capture.origins(expectedOrigin))
			if verifyErr == nil && href != "" && after != "" && after != href {
				waitBrowserRouteSettled(ctx, page, &inFlight)
				settledHref, settledErr := verifyBrowserOrigin(ctx, page, capture.origins(expectedOrigin))
				if settledErr == nil && settledHref != "" {
					recaptured, _ := browserCaptureReadyScreenshot(ctx, page, backend, &inFlight)
					afterRecapture, afterErr := verifyBrowserOrigin(ctx, page, capture.origins(expectedOrigin))
					if afterErr == nil && afterRecapture == settledHref {
						href = settledHref
						after = afterRecapture
						verifyErr = nil
						output.Screenshot = recaptured
						retried = true
					} else {
						href = settledHref
						after = afterRecapture
						verifyErr = afterErr
					}
				} else {
					after = settledHref
					verifyErr = settledErr
				}
			}
			if verifyErr != nil || href == "" || after != href {
				output.FinalURL = ""
				output.Screenshot = &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "failed", StopReason: "screenshot-document-changed", Error: "document changed or could not be verified during screenshot"}}
			} else {
				output.FinalURL = href
				if retried && input.Eval != "" && len(output.Samples) == 2 {
					_, raw, sampleErr := evalBrowserSample(ctx, page, "", capture.origins(expectedOrigin), input.Eval)
					if sampleErr == nil && len(raw) <= 2<<20 {
						output.Observation = json.RawMessage(raw)
						output.Samples[1] = json.RawMessage(raw)
					}
				}
				if !resourcesReady && output.Screenshot.State == "complete" {
					// Only mark resource-readiness-deadline if the document itself hadn't
					// finished loading or the captured screenshot has no rendered text and is blank.
					docStatus, docErr := page.Context(ctx).Eval(`() => ({
 complete: document.readyState === "complete",
 hasText: !!(document.body && document.body.innerText.trim().length > 0)
})`)
					docComplete := docErr == nil && docStatus.Value.Get("complete").Bool()
					hasText := docErr == nil && docStatus.Value.Get("hasText").Bool()
					if !docComplete || (!hasText && browserScreenshotNearWhite(output.Screenshot)) {
						output.Screenshot.State = "partial"
						output.Screenshot.StopReason = "resource-readiness-deadline"
						output.Screenshot.Error = "page readiness exceeded the bounded render window"
					} else {
						resourcesReady = true
					}
				}
			}
		}
	}
	stateMu.Lock()
	output.JSDOMPartial = output.JSDOMPartial || !resourcesReady
	waf := output.WAF
	stateMu.Unlock()
	if waf != nil {
		_, rawDOM, domErr := evalBrowserSample(ctx, page, waitDOMReadyJS, capture.origins(expectedOrigin), `() => document.documentElement.outerHTML`)
		var dom string
		if domErr == nil && json.Unmarshal(rawDOM, &dom) == nil {
			waf.SetDOM(dom, "static-inert-dom")
		}
		stateMu.Lock()
		output.Partial = true
		stateMu.Unlock()
	}
	if output.JSDOMError != "" && !input.Screenshot {
		return output, errors.New(output.JSDOMError)
	}
	finishedWork = true
	return output, nil
}

func classifyBrowserRedirect(base *url.URL, status int, headers http.Header) (dest string, isRedirect bool, sameOrigin bool) {
	if status < 300 || status >= 400 {
		return "", false, false
	}
	loc := strings.TrimSpace(headers.Get("Location"))
	if loc == "" {
		return "", false, false
	}
	if len(loc) > 4096 {
		return loc[:4096], true, false
	}
	parsed, err := base.Parse(loc)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return loc, true, false
	}
	return parsed.String(), true, webevidence.BrowserURLAllowed(base, parsed)
}

func isTransientNavError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Execution context was destroyed") ||
		strings.Contains(msg, "Cannot find context with specified id") ||
		strings.Contains(msg, "Inspected target navigated or closed")
}

func evalBrowserSample(ctx context.Context, page *rod.Page, waitJS string, expectedOrigin []string, collector string) (string, []byte, error) {
	originJSON, _ := json.Marshal(expectedOrigin)
	script := "async () => {" + waitJS + "if(!" + string(originJSON) + ".includes(location.origin)) throw new Error('browser document escaped fixed origin'); return {href: location.href, value: (" + collector + ")()}; }"
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		options := rod.Eval(script)
		options.AwaitPromise = true
		observed, err := page.Context(ctx).Evaluate(options)
		if err == nil {
			raw, marshalErr := observed.Value.MarshalJSON()
			if marshalErr != nil {
				return "", nil, marshalErr
			}
			var envelope struct {
				Href  string          `json:"href"`
				Value json.RawMessage `json:"value"`
			}
			if unmarshalErr := json.Unmarshal(raw, &envelope); unmarshalErr != nil {
				return "", nil, unmarshalErr
			}
			return envelope.Href, envelope.Value, nil
		}
		lastErr = err
		if !isTransientNavError(err) || ctx.Err() != nil {
			break
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return "", nil, context.Cause(ctx)
		}
	}
	return "", nil, lastErr
}

func verifyBrowserOrigin(ctx context.Context, page *rod.Page, expectedOrigin []string) (string, error) {
	originJSON, _ := json.Marshal(expectedOrigin)
	script := "() => { if(!" + string(originJSON) + ".includes(location.origin)) throw new Error('browser document escaped fixed origin'); return location.href; }"
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		res, err := page.Context(ctx).Evaluate(rod.Eval(script))
		if err == nil {
			return res.Value.Str(), nil
		}
		lastErr = err
		if !isTransientNavError(err) || ctx.Err() != nil {
			break
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return "", context.Cause(ctx)
		}
	}
	return "", lastErr
}

func validBrowserSeed(seed webevidence.Response, target *url.URL) bool {
	if target == nil {
		return false
	}
	return sameBrowserRequestURL(seed.URL, target.String()) &&
		seed.Completeness == "full" &&
		seed.StatusCode >= 200 && seed.StatusCode < 600 &&
		len(seed.Body) <= webevidence.MaxBody &&
		seed.DecodedBytes == len(seed.Body) &&
		seed.BodySHA256 == webevidence.SHA256(seed.Body)
}

func sameBrowserRequestURL(aRaw, bRaw string) bool {
	if aRaw == bRaw {
		return true
	}
	a, errA := url.Parse(aRaw)
	b, errB := url.Parse(bRaw)
	if errA != nil || errB != nil {
		return false
	}
	norm := func(u *url.URL) (string, string, string, string, string) {
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
		port := u.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else if scheme == "http" {
				port = "80"
			}
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		return scheme, host, port, p, u.RawQuery
	}
	sa, ha, pa, pathA, qa := norm(a)
	sb, hb, pb, pathB, qb := norm(b)
	return sa != "" && sa == sb && ha == hb && pa == pb && pathA == pathB && qa == qb
}

const (
	browserPriorityCritical = 0
	browserPriorityData     = 1
	browserPriorityLow      = 2
)

type browserResourceGate struct {
	mu       sync.Mutex
	cond     *sync.Cond
	limit    int
	lowLimit int
	inUse    int
	lowInUse int
	waiting  [3]int
}

func newBrowserResourceGate(limit, lowLimit int) *browserResourceGate {
	g := &browserResourceGate{limit: max(1, limit), lowLimit: max(1, lowLimit)}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *browserResourceGate) wakeAll() {
	g.mu.Lock()
	g.cond.Broadcast()
	g.mu.Unlock()
}

func (g *browserResourceGate) acquire(ctx context.Context, priority int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waiting[priority]++
	defer func() { g.waiting[priority]-- }()
	for {
		if ctx.Err() != nil {
			return false
		}
		if g.canAdmitLocked(priority) {
			g.inUse++
			if priority == browserPriorityLow {
				g.lowInUse++
			}
			return true
		}
		g.cond.Wait()
	}
}

func (g *browserResourceGate) canAdmitLocked(priority int) bool {
	if g.inUse >= g.limit {
		return false
	}
	switch priority {
	case browserPriorityCritical:
		return true
	case browserPriorityData:
		return g.waiting[browserPriorityCritical] == 0
	default:
		return g.lowInUse < g.lowLimit && g.waiting[browserPriorityCritical] == 0 && g.waiting[browserPriorityData] == 0
	}
}

func (g *browserResourceGate) release(priority int) {
	g.mu.Lock()
	g.inUse--
	if priority == browserPriorityLow {
		g.lowInUse--
	}
	g.cond.Broadcast()
	g.mu.Unlock()
}

func browserResourcePriority(e *proto.FetchRequestPaused) int {
	u, _ := url.Parse(e.Request.URL)
	if isFaviconResource(u, e.ResourceType) {
		return browserPriorityLow
	}
	switch e.ResourceType {
	case proto.NetworkResourceTypeDocument, proto.NetworkResourceTypeScript, proto.NetworkResourceTypeStylesheet:
		return browserPriorityCritical
	case proto.NetworkResourceTypeXHR, proto.NetworkResourceTypeFetch:
		return browserPriorityData
	default:
		return browserPriorityLow
	}
}

func isFaviconResource(u *url.URL, kind proto.NetworkResourceType) bool {
	if kind == proto.NetworkResourceTypeOther {
		return true
	}
	if u == nil {
		return false
	}
	lower := strings.ToLower(u.Path)
	return strings.HasSuffix(lower, "/favicon.ico") || strings.HasSuffix(lower, "/favicon.png") || strings.Contains(lower, "/favicon")
}

// These dependencies can affect initialization/layout. Favicon/beacon/image/font/third-party
// diagnostics remain visible but do not by themselves invalidate DOM or pixels.
func browserCriticalResource(kind proto.NetworkResourceType) bool {
	switch kind {
	case proto.NetworkResourceTypeDocument, proto.NetworkResourceTypeStylesheet,
		proto.NetworkResourceTypeScript, proto.NetworkResourceTypeXHR,
		proto.NetworkResourceTypeFetch:
		return true
	}
	return false
}

func browserSubresourceBodyLimit(kind proto.NetworkResourceType) int {
	switch kind {
	case proto.NetworkResourceTypeScript,
		proto.NetworkResourceTypeStylesheet,
		proto.NetworkResourceTypeFont,
		proto.NetworkResourceTypeOther,
		proto.NetworkResourceTypeXHR,
		proto.NetworkResourceTypeFetch,
		proto.NetworkResourceTypeManifest,
		proto.NetworkResourceTypePrefetch:
		return webevidence.MaxBrowserResourceBody
	default:
		return webevidence.MaxBody
	}
}

func waitBrowserSettle(ctx context.Context, page *rod.Page, inFlight *atomic.Int32, minWait time.Duration) bool {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= time.Second {
		return false
	}
	reserve := time.Second
	if time.Until(deadline) > 3*time.Second {
		reserve = 2 * time.Second
	}
	// Spend the remaining render budget on dependencies, keeping a bounded
	// buffer for sampling/capture so pages do not time out mid-screenshot.
	settleCtx, cancel := context.WithDeadline(ctx, deadline.Add(-reserve))
	defer cancel()
	started := time.Now()
	var quietSince time.Time
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for settleCtx.Err() == nil {
		ready, err := page.Context(settleCtx).Eval(`() => document.readyState === "complete" &&
 (!document.fonts || document.fonts.status === "loaded") &&
 Array.from(document.images).every(image => image.complete)`)
		if err != nil && !isTransientNavError(err) {
			return false
		}
		if err == nil && ready.Value.Bool() && inFlight.Load() == 0 {
			if quietSince.IsZero() {
				quietSince = time.Now()
			}
			if time.Since(started) >= minWait && time.Since(quietSince) >= browserSettleQuietWait {
				// Two frames give resource callbacks and layout a chance to paint.
				return waitBrowserPaintFrames(settleCtx, page)
			}
		} else {
			quietSince = time.Time{}
		}
		select {
		case <-ticker.C:
		case <-settleCtx.Done():
			return false
		}
	}
	return false
}

func browserFulfill(page *rod.Page, e *proto.FetchRequestPaused, status int, headers http.Header, body []byte, document bool) error {
	// Rod encodes a nil []byte as JSON null, which is not a CDP binary
	// parameter. An empty HTTP body must still be the base64 string "".
	if body == nil {
		body = []byte{}
	}
	values := []*proto.FetchHeaderEntry{}
	for key, entries := range headers {
		switch strings.ToLower(key) {
		case "content-length", "content-encoding", "transfer-encoding", "connection":
			continue
		}
		for _, value := range entries {
			values = append(values, &proto.FetchHeaderEntry{Name: key, Value: value})
		}
	}
	if document {
		values = append(values, &proto.FetchHeaderEntry{Name: "Content-Security-Policy", Value: "worker-src 'none'; frame-src 'none'; object-src 'none'"})
	}
	values = append(values, &proto.FetchHeaderEntry{Name: "Content-Length", Value: fmt.Sprint(len(body))})
	return (proto.FetchFulfillRequest{RequestID: e.RequestID, ResponseCode: status, ResponseHeaders: values, Body: body}).Call(page)
}

// Sum the isolated process tree before reuse; recycle at a bounded aggregate RSS.
// Chromium's per-renderer JS heap is also capped to 128 MiB at launch.
func browserTreeRSS(pid int) (uint64, error) {
	if runtime.GOOS == "linux" {
		return browserProcTreeRSS(pid)
	}
	root, err := process.NewProcess(int32(pid))
	if err != nil {
		return 0, err
	}
	pending := []*process.Process{root}
	var total uint64
	for len(pending) > 0 {
		p := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		memory, readErr := p.MemoryInfo()
		if readErr != nil {
			return 0, readErr
		}
		total += memory.RSS
		children, _ := p.Children()
		pending = append(pending, children...)
	}
	return total, nil
}

// Drain only already accepted work, never arbitrary network-idle. The caller
// closes admission first and force-cancels requests if this bound is exhausted.
func drainBrowserRequests(ctx context.Context, requests *sync.WaitGroup, limit time.Duration) (<-chan struct{}, bool) {
	finished := make(chan struct{})
	go func() { requests.Wait(); close(finished) }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-finished:
		return finished, true
	case <-ctx.Done():
		return finished, false
	case <-timer.C:
		return finished, false
	}
}
