package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

const screenshotEngine = "rod-v0.116.2/screenshot/system-chrome"
const headlessShellScreenshotEngine = "rod-v0.116.2/screenshot/chrome-headless-shell"
const obscuraVersion = "Obscura/0.2.8-shen.2 (2a79d28c6cca58949a96f54c859be32d075ee3e2)"
const obscuraScreenshotEngine = "obscura-v0.2.8-shen.2/screenshot/native-render"

// Select only for screenshot-bearing work. JS-only retains the existing engine.
// Invalid configuration is an explicit failure, never a silent fallback/refetch.
func screenshotBackend(selected bool) (string, error) {
	if !selected {
		return "chrome", nil
	}
	switch value := os.Getenv("WEB_SCREENSHOT_ENGINE"); value {
	case "", "chrome":
		return "chrome", nil
	case "obscura":
		return "obscura", nil
	case "headless-shell":
		return "headless-shell", nil
	default:
		return "", fmt.Errorf("invalid WEB_SCREENSHOT_ENGINE %q (want chrome, headless-shell or obscura)", value)
	}
}

func selectedScreenshotEngine() string {
	if os.Getenv("WEB_SCREENSHOT_ENGINE") == "headless-shell" {
		return headlessShellScreenshotEngine
	}
	if os.Getenv("WEB_SCREENSHOT_ENGINE") == "obscura" {
		return obscuraScreenshotEngine
	}
	return screenshotEngine
}

const screenshotWidth = 1280
const screenshotHeight = 720

// Optional read-only test observation. Production leaves this nil; the owned
// benchmark test binary records capture latency and the page's rendered text.
var observeScreenshot func(*rod.Page, time.Duration)

func browserCaptureReadyScreenshot(ctx context.Context, page *rod.Page, backend string, inFlight *atomic.Int32) (*webevidence.BrowserScreenshot, bool) {
	shot := browserCaptureScreenshot(page, backend)
	if !browserScreenshotNearWhite(shot) {
		return shot, false
	}
	// A legitimate empty/white page is valid. Retry only when its live DOM also
	// looks like an uninitialized application, using the original page budget.
	shell, err := page.Context(ctx).Eval(`() => !!(document.body && document.body.innerText.trim().length < 40 &&
 document.scripts.length && document.querySelector('#root,#app,#__next,#__nuxt,[data-reactroot],app-root,#main,.app'))`)
	if err != nil || !shell.Value.Bool() {
		return shot, false
	}
	retried := false
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) > 1500*time.Millisecond {
		waitBrowserSPAHydration(ctx, page, inFlight)
		retry := browserCaptureScreenshot(page, backend)
		retried = true
		if len(retry.PNG) > 0 {
			shot = retry
		}
	}
	if browserScreenshotNearWhite(shot) {
		shot.State, shot.StopReason = "partial", "blank-spa-shell"
		shot.Error = "near-white screenshot with an uninitialized application shell after bounded paint wait"
	} else if retried && shot.State == "complete" {
		shot.StopReason = "blank-spa-recaptured"
	}
	return shot, retried
}

func waitBrowserSPAHydration(ctx context.Context, page *rod.Page, inFlight *atomic.Int32) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	available := time.Until(deadline) - 1100*time.Millisecond
	if available <= 0 {
		return
	}
	window := min(2800*time.Millisecond, available)
	hydrateCtx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	started := time.Now()
	var quietSince time.Time
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for hydrateCtx.Err() == nil {
		res, err := page.Context(hydrateCtx).Eval(`() => {
 const ready = document.readyState === "complete" &&
  (!document.fonts || document.fonts.status === "loaded") &&
  Array.from(document.images).every(image => image.complete);
 const hydrated = !!(document.body && (document.body.innerText.trim().length >= 40 ||
  document.querySelector('input,button,form,table,canvas,svg,img')));
 return {ready, hydrated};
}`)
		if err != nil && !isTransientNavError(err) {
			return
		}
		ready := err == nil && res.Value.Get("ready").Bool()
		hydrated := err == nil && res.Value.Get("hydrated").Bool()
		if ready && inFlight.Load() == 0 {
			if quietSince.IsZero() {
				quietSince = time.Now()
			}
			elapsed := time.Since(started)
			quietFor := time.Since(quietSince)
			if (hydrated && elapsed >= 350*time.Millisecond && quietFor >= 150*time.Millisecond) ||
				(elapsed >= 1200*time.Millisecond && quietFor >= 300*time.Millisecond) {
				waitBrowserPaintFrames(hydrateCtx, page)
				return
			}
		} else {
			quietSince = time.Time{}
		}
		select {
		case <-ticker.C:
		case <-hydrateCtx.Done():
			return
		}
	}
}

func waitBrowserRouteSettled(ctx context.Context, page *rod.Page, inFlight *atomic.Int32) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	available := time.Until(deadline) - 800*time.Millisecond
	if available <= 150*time.Millisecond {
		return
	}
	settleCtx, cancel := context.WithTimeout(ctx, min(1500*time.Millisecond, available))
	defer cancel()
	started := time.Now()
	var quietSince time.Time
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for settleCtx.Err() == nil {
		ready, err := page.Context(settleCtx).Eval(`() => document.readyState === "complete" &&
 (!document.fonts || document.fonts.status === "loaded") &&
 Array.from(document.images).every(image => image.complete)`)
		if err != nil && !isTransientNavError(err) {
			return
		}
		if err == nil && ready.Value.Bool() && inFlight.Load() == 0 {
			if quietSince.IsZero() {
				quietSince = time.Now()
			}
			if time.Since(started) >= 150*time.Millisecond && time.Since(quietSince) >= 100*time.Millisecond {
				waitBrowserPaintFrames(settleCtx, page)
				return
			}
		} else {
			quietSince = time.Time{}
		}
		select {
		case <-ticker.C:
		case <-settleCtx.Done():
			return
		}
	}
}

func waitBrowserPaintFrames(ctx context.Context, page *rod.Page) bool {
	paintCtx, stopPaint := context.WithTimeout(ctx, 250*time.Millisecond)
	defer stopPaint()
	options := rod.Eval(`async () => { await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))); }`)
	options.AwaitPromise = true
	_, err := page.Context(paintCtx).Evaluate(options)
	return err == nil
}

func browserScreenshotNearWhite(shot *webevidence.BrowserScreenshot) bool {
	if shot == nil || shot.State != "complete" || len(shot.PNG) == 0 {
		return false
	}
	img, err := renderimage.DecodeScreenshot(shot)
	if err != nil {
		return false
	}
	white, total := 0, 0
	for y := img.Bounds().Min.Y; y < img.Bounds().Max.Y; y += 4 {
		for x := img.Bounds().Min.X; x < img.Bounds().Max.X; x += 4 {
			r, g, b, _ := img.At(x, y).RGBA()
			if r>>8 >= 245 && g>>8 >= 245 && b>>8 >= 245 {
				white++
			}
			total++
		}
	}
	return total > 0 && white*1000 >= total*995
}

func browserCaptureScreenshot(page *rod.Page, backend string) *webevidence.BrowserScreenshot {
	if observeScreenshot != nil {
		started := time.Now()
		defer func() { observeScreenshot(page, time.Since(started)) }()
	}
	output := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "failed"}}
	// The caller sets a fixed device viewport. Capture only the first screen,
	// so long documents cannot expand the screenshot allocation.
	guard := func() error {
		raw, err := page.Call(page.GetContext(), string(page.SessionID), "Page.getLayoutMetrics", struct{}{})
		if err != nil {
			return err
		}
		// Decode only the float-valued CSS viewport we use. Obscura serializes
		// legacy integer fields as 0.0, which old Rod generated types reject.
		var metrics struct {
			CSSVisualViewport *struct{ ClientWidth, ClientHeight float64 } `json:"cssVisualViewport"`
		}
		if err = json.Unmarshal(raw, &metrics); err != nil {
			return err
		}
		if metrics.CSSVisualViewport == nil || metrics.CSSVisualViewport.ClientWidth != screenshotWidth || metrics.CSSVisualViewport.ClientHeight != screenshotHeight {
			return errors.New("screenshot viewport differs from fixed1280x720")
		}
		size, err := page.Eval(`() => document.documentElement.outerHTML.length`)
		if err != nil {
			return err
		}
		if size.Value.Int() > webevidence.MaxBody {
			return errors.New("screenshot rendered HTML exceeds bounded SDK body limit")
		}
		return nil
	}
	// The caller already waited for DOMContentLoaded and a bounded SPA window.
	// CDP encodes WebP directly, avoiding an intermediate multi-megabyte PNG.
	data, err := func() ([]byte, error) {
		if err := guard(); err != nil {
			return nil, err
		}
		quality := 75
		options := &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatWebp, Quality: &quality}
		// Pinned Obscura exposes a lossless WebP encoder and rejects a quality
		// parameter. Keep that explicit backend native; never change renderer.
		if backend == "obscura" {
			options.Quality = nil
		}
		return page.Screenshot(false, options)
	}()
	if err != nil {
		output.Error = err.Error()
		output.StopReason = "screenshot-capture-error"
		return output
	}
	return validateCapturedImage(data, "image/webp")
}

func validateCapturedScreenshot(data []byte) *webevidence.BrowserScreenshot {
	return validateCapturedImage(data, "image/png")
}

func validateCapturedImage(data []byte, mediaType string) *webevidence.BrowserScreenshot {
	output := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "failed"}}
	if len(data) > webevidence.MaxScreenshot {
		output.State = "partial"
		output.Error = "screenshot exceeds byte limit"
		output.StopReason = "screenshot-byte-limit"
		return output
	}
	output.PNG, output.MediaType = data, mediaType
	_, err := renderimage.DecodeScreenshot(output)
	if err != nil || output.Width != screenshotWidth || output.Height != screenshotHeight {
		output.State = "partial"
		output.PNG = nil
		output.Error = "invalid or oversized screenshot pixels"
		output.StopReason = "screenshot-dimension-limit"
		return output
	}
	output.State = "complete"
	return output
}
