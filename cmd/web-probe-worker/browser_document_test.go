package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"scanplatform/internal/webevidence"
)

func TestScreenshotDocumentIdentity(t *testing.T) {
	for _, waf := range []bool{false, true} {
		name := "redirect-success"
		if waf {
			name = "redirect-waf"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
			localScreenshotRuntime(t, "chrome")
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					http.Redirect(w, r, "/captured#actual-fragment", 302)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if waf {
					w.Header().Set("Cf-Mitigated", "challenge")
					w.WriteHeader(403)
				}
				fmt.Fprint(w, `<!doctype html><html><head><title>Actual captured document</title><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(20,100,180)"><h1>Actual captured document</h1></body></html>`)
			}))
			defer target.Close()
			previous := observeScreenshot
			defer func() { observeScreenshot = previous }()
			var actualURL string
			observeScreenshot = func(page *rod.Page, _ time.Duration) {
				v, err := page.Eval(`()=>location.href`)
				if err != nil {
					t.Error(err)
					return
				}
				actualURL = v.Value.Str()
			}
			result, err := probeBrowser(context.Background(), webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: name, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: target.URL + "/start", ConnectIP: "127.0.0.1", MaxRequests: 4, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}}})
			if err != nil {
				t.Fatal(err)
			}
			assertBrowserWebPOnDisk(t, result.Screenshot)
			if dir := os.Getenv("REVIEW_CAPTURE_DIR"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, name+".webp"), result.Screenshot.PNG, 0600); err != nil {
					t.Fatal(err)
				}
				result.Screenshot.PNG = nil
				raw, _ := json.MarshalIndent(map[string]any{"input_url": target.URL + "/start", "actual_screenshot_url": actualURL, "result": result}, "", "  ")
				if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("input=%s/start actual screenshot=%s result stop=%s screenshot=%+v requests=%d", target.URL, actualURL, result.StopReason, result.Screenshot.WebStage, result.Requests)
			raw, _ := json.Marshal(result)
			var envelope map[string]any
			_ = json.Unmarshal(raw, &envelope)
			if _, ok := envelope["final_url"]; !ok {
				t.Error("actual screenshot document URL is lost from BrowserResult (fragment cannot be recovered from HTTP attempts)")
			}
			if result.FinalURL != actualURL || result.FinalURL != target.URL+"/captured#actual-fragment" || len(result.Matches) != 0 {
				t.Fatal("screenshot-only provenance depends on positive JS evidence", result.FinalURL, actualURL)
			}
		})
	}
}
