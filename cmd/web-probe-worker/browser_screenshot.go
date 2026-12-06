package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
