package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"os"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"scanplatform/internal/webevidence"
)

const screenshotEngine = "rod-v0.116.2/screenshot/system-chrome"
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
	default:
		return "", fmt.Errorf("invalid WEB_SCREENSHOT_ENGINE %q (want chrome or obscura)", value)
	}
}

func selectedScreenshotEngine() string {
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

func browserCaptureScreenshot(page *rod.Page) *webevidence.BrowserScreenshot {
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
	// Same load + requestIdleCallback(1s deadline) condition as the httpx
	// helper, but propagate idle errors and avoid copying unused page HTML.
	data, err := func() ([]byte, error) {
		waitCtx, cancelWait := context.WithTimeout(page.GetContext(), 1500*time.Millisecond)
		waitErr := page.Context(waitCtx).WaitLoad()
		cancelWait()
		if waitErr != nil && !(errors.Is(waitErr, context.DeadlineExceeded) && page.GetContext().Err() == nil) {
			return nil, waitErr
		}
		if err := page.WaitIdle(time.Second); err != nil {
			return nil, err
		}
		if err := guard(); err != nil {
			return nil, err
		}
		return page.Screenshot(false, &proto.PageCaptureScreenshot{})
	}()
	if err != nil {
		output.Error = err.Error()
		output.StopReason = "screenshot-capture-error"
		return output
	}
	return validateCapturedScreenshot(data)
}

func validateCapturedScreenshot(data []byte) *webevidence.BrowserScreenshot {
	output := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "failed"}}
	if len(data) > webevidence.MaxScreenshot {
		output.State = "partial"
		output.Error = "screenshot PNG exceeds byte limit"
		output.StopReason = "screenshot-byte-limit"
		return output
	}
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width < 1 || config.Height < 1 || config.Width != screenshotWidth || config.Height != screenshotHeight {
		output.State = "partial"
		output.Error = "invalid or oversized screenshot PNG"
		output.StopReason = "screenshot-dimension-limit"
		return output
	}
	if _, err := png.Decode(bytes.NewReader(data)); err != nil || !bytes.HasSuffix(data, []byte{0, 0, 0, 0, 'I', 'E', 'N', 'D', 174, 66, 96, 130}) {
		output.Error = "invalid or incomplete screenshot PNG pixels"
		output.StopReason = "screenshot-invalid-png"
		return output
	}
	output.State = "complete"
	output.PNG = data
	output.Width = config.Width
	output.Height = config.Height
	output.SHA256 = webevidence.SHA256(data)
	return output
}
