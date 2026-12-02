package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFrozenNucleiRealHelperSwitches(t *testing.T) {
	if os.Getenv("HTTP_FROZEN_RULES_OUTPUT") == "" {
		t.Skip("set HTTP_FROZEN_RULES_OUTPUT and both TEST helper binaries")
	}
	raw, e := os.ReadFile(os.Getenv("HTTP_FROZEN_RULES_OUTPUT"))
	if e != nil {
		t.Fatal(e)
	}
	var rules []rulelib.Rule
	if e = json.Unmarshal(raw, &rules); e != nil {
		t.Fatal(e)
	}
	packageBytes, e := os.ReadFile("../fingerprintbundle/testdata/baseline-v2.json")
	if e != nil {
		t.Fatal(e)
	}
	pkg, e := fb.Decode(packageBytes)
	if e != nil {
		t.Fatal(e)
	}
	manifest, e := pkg.ManifestHash()
	if e != nil {
		t.Fatal(e)
	}
	digest := fb.Digest(packageBytes)
	cache := t.TempDir()
	t.Setenv("FINGERPRINT_CACHE_DIR", cache)
	if e = os.WriteFile(filepath.Join(cache, digest+".json"), packageBytes, 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("WEB_PROBE_BINARY", os.Getenv("TEST_WEB_PROBE_BINARY"))
	t.Setenv("FINGERPRINT_WORKER_BINARY", os.Getenv("TEST_FINGERPRINT_BINARY"))
	for _, tc := range []struct {
		name                     string
		passive, active, enabled bool
		want                     int
	}{
		{"active-enabled", false, true, true, 1}, {"passive-wrong-path", true, false, true, 0}, {"passive-positive", true, false, true, 1}, {"both-disabled", false, false, true, 0}, {"rule-disabled", true, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			var mu sync.Mutex
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if tc.name == "passive-positive" && r.URL.Path == "/" {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				if r.URL.Path == "/login" {
					fmt.Fprint(w, "Acme Portal")
				} else {
					fmt.Fprint(w, "ordinary")
				}
			}))
			defer target.Close()
			a := newHTTPXTestAgent(t, "unused")
			rules[0].Enabled = tc.enabled
			progress := &webevidence.EntryProgress{EntryURL: target.URL, ManifestHash: manifest, Deadline: time.Now().Add(25 * time.Second), MaxRequests: 20, MaxSegments: 1, Segment: 1, SegmentRequestLimit: 20}
			p := httpPayload{Endpoints: []Endpoint{{URL: target.URL, IP: "127.0.0.1", WorkKey: "review-entry"}}, Rules: append(append([]rulelib.Rule{}, rules...), httpxRule("review-cff", "ReviewNever", true, `{"html":["review-never-matches"]}`)), WebExecutionProfile: webevidence.FullProfile, FingerprintBundle: digest, FingerprintBundleSchema: fb.Schema, HTTPProgress: progress}
			p.WebScanOptions = &webevidence.WebScanOptions{Passive: tc.passive, Active: tc.active}
			payload, _ := json.Marshal(p)
			var observations []Observation
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if e = a.runHTTP(ctx, Task{ID: "review-task", AttemptNo: 1, Payload: payload}, func(o Observation) error { observations = append(observations, o); return nil }); e != nil {
				t.Fatal(e)
			}
			hits := 0
			for _, o := range observations {
				for _, tech := range o.Technologies {
					if tech.Name == "acme" {
						hits++
						if len(tech.RuleIDs) == 0 || !strings.Contains(strings.Join(tech.RuleIDs, ","), rules[0].ID) {
							t.Error("source ID lost")
						}
					}
				}
				if o.Error != "" {
					t.Errorf("execution error: %s", o.Error)
				}
			}
			out, _ := json.MarshalIndent(observations, "", "  ")
			if dir := os.Getenv("HTTP_CHAIN_EVIDENCE_DIR"); dir != "" {
				if e := os.WriteFile(filepath.Join(dir, "chain-"+tc.name+".json"), out, 0600); e != nil {
					t.Fatal(e)
				}
			}
			mu.Lock()
			t.Logf("hits=%d want=%d requests=%v", hits, tc.want, paths)
			mu.Unlock()
			if hits != tc.want {
				t.Errorf("frozen snapshot/helper/observation mismatch")
			}
		})
	}
}
