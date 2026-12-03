package webevidence

import (
	"strings"
	"time"
)

// Obscura hashes its installed native binary on every wrapper invocation. Allow
// load-dependent verification time without consuming the entire 10s screenshot
// budget (the subsequent renderer launch still has its own 4s limit).
const ObscuraIsolationCheckTimeout = 3 * time.Second

// Capability discovery checks Chrome (2s) then Obscura, without launching either.
// Leave room for check cleanup and helper startup/JSON around the inner budgets.
const ObscuraRendererCapabilityTimeout = ObscuraIsolationCheckTimeout + time.Second
const ObscuraHelperCapabilityTimeout = 2*time.Second + ObscuraRendererCapabilityTimeout + time.Second

// Legacy fields describe availability of both selected workloads. Missing
// per-runtime information is unknown, never proof that either engine is ready.
func (s *BrowserCapability) Summarize() {
	if s.JSDOM == nil && s.Screenshot == nil {
		s.Ready = false
		if s.UnavailableReason == "" {
			s.UnavailableReason = "JS/DOM and screenshot runtime readiness unknown (legacy status)"
		}
		return // Preserve an old Agent's explicit failure diagnostic/version.
	}
	s.Ready = s.JSDOM != nil && s.JSDOM.Ready && s.Screenshot != nil && s.Screenshot.Ready
	versions, reasons := []string{}, []string{}
	for i, item := range []*RendererCapability{s.JSDOM, s.Screenshot} {
		label := []string{"JS/DOM", "screenshot"}[i]
		if item == nil {
			reasons = append(reasons, label+": runtime readiness unknown")
			continue
		}
		label += " (" + item.Engine + ")"
		if item.Version != "" {
			versions = append(versions, label+": "+item.Version)
		}
		if item.Ready {
			reasons = append(reasons, label+": ready")
		} else {
			reason := item.UnavailableReason
			if reason == "" {
				reason = "runtime readiness unknown"
			}
			if len(reason) > 200 {
				reason = strings.ToValidUTF8(reason[:200], "") + "..."
			}
			reasons = append(reasons, label+": "+reason)
		}
	}
	s.Version = strings.Join(versions, "; ")
	if len(s.Version) > 128 {
		s.Version = strings.ToValidUTF8(s.Version[:128], "")
	}
	s.UnavailableReason = ""
	if !s.Ready {
		s.UnavailableReason = strings.Join(reasons, "; ")
		if len(s.UnavailableReason) > 512 {
			s.UnavailableReason = strings.ToValidUTF8(s.UnavailableReason[:512], "")
		}
	}
}
