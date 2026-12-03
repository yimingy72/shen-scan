package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"

	"scanplatform/internal/webevidence"
)

// These paths share the SDK favicon collector, but have different ownership:
// the main response, a separate redirected/fallback request, or inline bytes.
func TestFullRunnerFaviconTransactionSources(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		requests   int
	}{
		{"direct_ico", "/icon.ico", 1},
		{"redirected_ico", "/entry.ico", 2},
		{"inline_data", "/page", 1},
		{"relative_fallback", "/dir/page", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			icon := []byte{0, 0, 1, 0, 0xff, 0x80, 0x20, 0x0a}
			var hits, permits atomic.Int32
			target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Fixture-Transaction", fmt.Sprint(hits.Add(1)))
				switch r.URL.Path {
				case "/entry.ico":
					w.Header().Set("Location", "/actual-icon")
					w.WriteHeader(302)
				case "/icon.ico":
					if tc.name == "relative_fallback" {
						w.Header().Set("Location", "/actual-icon")
						w.WriteHeader(302)
						return
					}
					w.Header().Set("Content-Type", "image/x-icon")
					w.Write(icon)
				case "/actual-icon":
					w.Header().Set("Content-Type", "image/x-icon")
					w.Write(icon)
				case "/page":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprintf(w, `<html>内联图标<link rel="icon" href="data:image/x-icon;base64,%s"></html>`, base64.StdEncoding.EncodeToString(icon))
				case "/dir/page":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprint(w, `<html>相对图标<link rel="icon" href="icon.ico"></html>`)
				case "/dir/icon.ico":
					w.WriteHeader(404) // Empty first candidate; existing root fallback.
				default:
					t.Errorf("unexpected request %s", r.URL)
					w.WriteHeader(404)
				}
			})
			admission, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				var frame struct {
					Sequence int `json:"request_seq"`
				}
				if err := json.NewDecoder(r.Body).Decode(&frame); err != nil || frame.Sequence != int(permits.Add(1)) {
					t.Errorf("invalid permit sequence: %+v %v", frame, err)
				}
				json.NewEncoder(w).Encode(map[string]int{"valid_for_ms": 475, "waited_ms": 0})
			})
			input := fullInput(target.URL + tc.path)
			input.AdmissionURL, input.AdmissionToken = admission.URL, "fixture"
			input.MaxRequests = tc.requests
			result, err := probeFull(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if result.Requests != tc.requests || len(result.Attempts) != tc.requests || hits.Load() != int32(tc.requests) || permits.Load() != hits.Load() || len(result.Icons) != 1 {
				t.Fatalf("requests/hits/permits/icons=%d/%d/%d/%d want=%d", result.Requests, hits.Load(), permits.Load(), len(result.Icons), tc.requests)
			}
			primary := 0
			if tc.name == "redirected_ico" {
				primary = 1
			}
			if !reflect.DeepEqual(result.Response, result.Attempts[primary]) {
				t.Error("main response mixed transaction fields")
			}
			got := result.Icons[0]
			if !bytes.Equal(got.Body, icon) || got.BodySHA256 != webevidence.SHA256(icon) || got.DecodedBytes != len(icon) {
				t.Fatalf("binary icon changed: %x %s", got.Body, got.BodySHA256)
			}
			if tc.name == "inline_data" {
				if got.BodyStorage != "inline-favicon-data-url" || got.StatusCode != 0 {
					t.Error("inline icon invented a network transaction")
				}
			} else if !reflect.DeepEqual(got, result.Attempts[tc.requests-1]) {
				t.Errorf("icon fields are not the selected terminal transaction: %+v", got)
			}
			t.Logf("requests=%d hits=%d permits=%d main=%s icon=%s storage=%s", result.Requests, hits.Load(), permits.Load(), result.Response.URL, got.URL, got.BodyStorage)
		})
	}
}

func TestFullRunnerBlockedFaviconKeepsNavigation(t *testing.T) {
	var hits atomic.Int32
	main := []byte(`<html>主响应<link rel="icon" href="/favicon.ico"></html>`)
	target, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(main)
		case "/favicon.ico":
			w.Header().Set("Location", "http://"+r.Host+"/blocked")
			w.WriteHeader(302)
		default:
			t.Errorf("blocked resource was contacted: %s", r.URL)
		}
	})
	result, err := probeFull(context.Background(), fullInput(target.URL+"/start"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Requests != 2 || hits.Load() != 2 || len(result.Attempts) != 2 || len(result.Icons) != 0 {
		t.Fatalf("unexpected requests/hits/attempts/icons=%d/%d/%d/%d", result.Requests, hits.Load(), len(result.Attempts), len(result.Icons))
	}
	if !reflect.DeepEqual(result.Response, result.Attempts[0]) || !bytes.Equal(result.Response.Body, main) {
		t.Errorf("blocked auxiliary chain replaced navigation: primary=%s status=%d", result.Response.URL, result.Response.StatusCode)
	}
	if len(result.Redirects) != 1 || result.Redirects[0].AttemptIndex != 1 || result.Redirects[0].Outcome != "blocked_downgrade" {
		t.Errorf("blocked resource evidence lost: %+v", result.Redirects)
	}
}
