package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"scanplatform/internal/webevidence"
)

// One cheap capability query per Agent lifetime. Browser execution may update
// the cached diagnostic; heartbeat never spawns Chrome or a version subprocess.
func (a *Agent) browserAvailability() webevidence.BrowserCapability {
	a.browserCapabilityOnce.Do(func() {
		status := webevidence.BrowserCapability{
			JSDOM:      &webevidence.RendererCapability{Engine: "chrome", UnavailableReason: "per-runtime readiness not advertised by helper"},
			Screenshot: &webevidence.RendererCapability{Engine: browserTaskEngine(true), UnavailableReason: "per-runtime readiness not advertised by helper"},
		}
		binary, ok := webProbeBinary()
		if !ok {
			status.UnavailableReason = "web browser helper is not installed"
		} else {
			timeout := webevidence.ChromeHelperCapabilityTimeout
			if browserTaskEngine(true) == "obscura" {
				timeout = webevidence.ObscuraHelperCapabilityTimeout
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--capabilities")
			setProcessGroup(cmd)
			cmd.Env = []string{"NO_COLOR=1", "PATH=/usr/local/bin:/usr/bin:/bin"}
			cmd.Env = append(cmd.Env, browserEnvironment()...)
			if runtime.GOOS == "linux" && os.Geteuid() == 0 {
				cmd.Env = append(cmd.Env, "WEB_BROWSER_EXECUTABLE=/usr/local/libexec/shen-browser-chrome")
			}
			var out cappedWebBuffer
			cmd.Stdout = &out
			cmd.Stderr = &stderrTail{limit: 4096}
			var cap struct {
				webevidence.BrowserCapability
				ConcurrentItems int `json:"concurrent_browser_items"`
			}
			if err := cmd.Run(); err != nil {
				status.UnavailableReason = "browser helper capability check failed"
			} else if !out.overflow && json.Unmarshal(out.Bytes(), &cap) == nil {
				a.browserMaxTasks = max(1, min(3, cap.ConcurrentItems))
				for i, item := range []*webevidence.RendererCapability{cap.JSDOM, cap.Screenshot} {
					target := status.JSDOM
					if i == 1 {
						target = status.Screenshot
					}
					if item == nil || item.Engine != target.Engine {
						continue
					}
					target.Ready = item.Ready
					target.Version = boundedBrowserDiagnostic(item.Version, 128)
					target.UnavailableReason = boundedBrowserDiagnostic(item.UnavailableReason, 512)
					if target.Ready {
						target.UnavailableReason = ""
					}
				}
			}
		}
		if status.UnavailableReason != "" {
			status.JSDOM.UnavailableReason = status.UnavailableReason
			status.Screenshot.UnavailableReason = status.UnavailableReason
		}
		status.Summarize()
		a.browserCapabilityMu.Lock()
		a.browserCapability = status
		a.browserCapabilityMu.Unlock()
	})
	a.browserCapabilityMu.Lock()
	defer a.browserCapabilityMu.Unlock()
	// Callers serialize snapshots outside the mutex; do not share mutable pointers.
	status := a.browserCapability
	if status.JSDOM != nil {
		value := *status.JSDOM
		status.JSDOM = &value
	}
	if status.Screenshot != nil {
		value := *status.Screenshot
		status.Screenshot = &value
	}
	return status
}

func boundedBrowserDiagnostic(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > limit {
		return strings.ToValidUTF8(value[:limit], "")
	}
	return value
}

// Selection uses the frozen task option, exactly as the helper does. A bad
// screenshot setting does not affect Chrome-only JS/DOM tasks.
func browserTaskEngine(screenshot bool) string {
	if !screenshot {
		return "chrome"
	}
	switch os.Getenv("WEB_SCREENSHOT_ENGINE") {
	case "", "chrome":
		return "chrome"
	case "obscura":
		return "obscura"
	case "headless-shell":
		return "headless-shell"
	default:
		return "invalid"
	}
}

func (a *Agent) recordBrowserAvailability(result webevidence.BrowserResult, screenshot bool) {
	_ = a.browserAvailability()
	engine := browserTaskEngine(screenshot)
	if engine == "invalid" {
		return
	}
	a.browserCapabilityMu.Lock()
	defer a.browserCapabilityMu.Unlock()
	for _, status := range []*webevidence.RendererCapability{a.browserCapability.JSDOM, a.browserCapability.Screenshot} {
		if status == nil || status.Engine != engine {
			continue
		}
		if result.StopReason == "browser-unavailable" {
			status.Ready = false
			status.UnavailableReason = boundedBrowserDiagnostic(result.Error, 512)
			if status.UnavailableReason == "" {
				status.UnavailableReason = "browser helper reported runtime unavailable"
			}
		} else if result.BrowserVersion != "" {
			status.Ready = true
			status.Version = boundedBrowserDiagnostic(result.BrowserVersion, 128)
			status.UnavailableReason = ""
		}
	}
	a.browserCapability.Summarize()
}
