package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	scanagent "scanplatform/internal/agent"
	"scanplatform/internal/webevidence"
)

// Seed only the already-accepted HTTP parent, then derive the browser task and
// run a real Agent: claim -> helper IPC -> batch -> complete -> protected image.
// Native preflight is injected by the explicit test-only helper; local permits
// assert production rejection before granting this one owned fixture origin.
func TestIntegrationRendererAgentControl(t *testing.T) {
	helper := os.Getenv("TEST_BROWSER_FIXTURE_HELPER")
	if helper == "" {
		t.Skip("set TEST_BROWSER_FIXTURE_HELPER to the owned-local harness")
	}
	for _, engine := range []string{"chrome", "obscura"} {
		for _, state := range []string{"complete", "partial"} {
			t.Run(engine+"-"+state, func(t *testing.T) {
				t.Setenv("WEB_PROBE_BINARY", helper)
				t.Setenv("WEB_SCREENSHOT_ENGINE", engine)
				s, h := newPolicyTestServer(t, "renderer_integration")
				adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
				ctx := context.Background()
				query := func(q string, args ...any) {
					t.Helper()
					if _, err := s.db.Exec(ctx, q, args...); err != nil {
						t.Fatal(err)
					}
				}
				var hits, permits atomic.Int32
				fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					if r.URL.Path != "/" || r.UserAgent() != "shen-scan/3" {
						t.Errorf("unexpected HTTP %s UA=%q", r.URL, r.UserAgent())
					}
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<!doctype html><link rel="icon" href="data:,"><body style="margin:0;background:rgb(10,210,30)">integration screenshot`)
					if state == "partial" {
						fmt.Fprint(w, `<script>throw new Error('integration synchronous exception')</script>`)
					}
				}))
				defer fixture.Close()
				u, _ := url.Parse(fixture.URL)
				port, _ := strconv.Atoi(u.Port())
				options := &webevidence.WebScanOptions{Screenshot: true}
				snapshot := ruleSnapshot{WebScanOptions: options, WebBrowserProfile: webevidence.BrowserProfile}
				snapshotRaw, _ := json.Marshal(snapshot)
				query(`INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('shot-run','integration screenshot','["192.0.2.42"]','{http}','running',$1)`, snapshotRaw)
				endpoint := taskEndpoint{IP: "127.0.0.1", URL: fixture.URL + "/", WorkKey: "screenshot-entry"}
				identity := webevidence.ExecutionIdentity{TaskID: "shot-parent", AttemptNo: 1, EntryURL: endpoint.URL, EntryID: endpoint.WorkKey}
				probe := webevidence.ProbeResult{Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, Identity: identity, CFFSHA256: webevidence.SHA256(nil), Response: webevidence.Response{URL: endpoint.URL, ConnectIP: endpoint.IP, Host: u.Host, StatusCode: 200, Completeness: "full", Headers: map[string][]string{"Content-Type": {"text/html"}}}}
				evidence, _ := json.Marshal(map[string]any{"probe": probe, "fingerprint": webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}})
				base := Observation{Kind: "http", Target: endpoint.IP, IP: endpoint.IP, Port: port, URL: endpoint.URL, WorkKey: endpoint.WorkKey, StatusCode: 200, Title: engine + " " + state, Coverage: "complete", HTTPProgress: &webevidence.EntryProgress{Complete: true}, WebScanOptions: options, Evidence: string(evidence)}
				raw, _ := json.Marshal(base)
				payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{endpoint}, "web_scan_options": options, "web_browser_profile": webevidence.BrowserProfile})
				query(`INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key,state,attempt_no,accepted_attempt_no,completion_id,coverage) VALUES('shot-parent','shot-run','http',$1,'parent','192.0.2.42','completed',1,1,'parent-completion','complete')`, payload)
				query(`INSERT INTO task_targets(task_id,target_key) VALUES('shot-parent','192.0.2.42')`)
				query(`INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES('shot-base','shot-run','shot-parent',1,0,0,'192.0.2.42',$1)`, raw)
				tx, err := s.db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err = deriveBrowserTasks(ctx, tx, "shot-parent", "shot-run", 1, "parent-completion", payload); err != nil {
					tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				query(`UPDATE worker_pool SET enabled=true`)
				mux := http.NewServeMux()
				mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasSuffix(r.URL.Path, "/http-permit") {
						h.ServeHTTP(w, r)
						return
					}
					var p httpPermitRequest
					if json.NewDecoder(r.Body).Decode(&p) != nil || p.ConnectIP != "127.0.0.1" || p.Host != "127.0.0.1" || p.Port != port {
						http.Error(w, "fixture origin mismatch", 400)
						return
					}
					raw, _ := json.Marshal(p)
					checkRequest := r.Clone(r.Context())
					checkRequest.Header.Del("Accept-Encoding")
					checkRequest.Body = io.NopCloser(bytes.NewReader(raw))
					check := httptest.NewRecorder()
					h.ServeHTTP(check, checkRequest)
					if check.Code != 400 || !strings.Contains(check.Body.String(), "connect IP is not authorized") {
						http.Error(w, "production guard changed", 500)
						return
					}
					permits.Add(1)
					now := time.Now()
					writeJSON(w, 200, map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(time.Second)})
				}))
				mux.Handle("/", http.FileServer(http.Dir("../../web/dist")))
				central := httptest.NewServer(mux)
				defer central.Close()
				a, err := scanagent.New(scanagent.Config{ControlURL: central.URL, JoinToken: "join-policy", InstanceID: "renderer-fixture", Hostname: "local", SessionID: "renderer-session", PortExecutor: "connect", AllowPrivateTargets: true, MaxTasks: 1, EndpointConcurrency: 6, MetadataURL: "off"})
				if err != nil {
					t.Fatal(err)
				}
				workerCtx, cancel := context.WithCancel(ctx)
				done := make(chan error, 1)
				go func() { done <- a.Run(workerCtx) }()
				defer func() {
					cancel()
					select {
					case <-done:
					case <-time.After(10 * time.Second):
						t.Error("Agent did not stop")
					}
				}()
				var child, assetID string
				if err = s.db.QueryRow(ctx, `SELECT id FROM tasks WHERE run_id='shot-run' AND id!='shot-parent'`).Scan(&child); err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(35 * time.Second)
				for {
					var taskState string
					if err = s.db.QueryRow(ctx, `SELECT state FROM tasks WHERE id=$1`, child).Scan(&taskState); err != nil {
						t.Fatal(err)
					}
					if taskState == "completed" {
						break
					}
					if time.Now().After(deadline) {
						var details []byte
						_ = s.db.QueryRow(ctx, `SELECT row_to_json(t) FROM tasks t WHERE id=$1`, child).Scan(&details)
						t.Fatalf("browser did not complete: %s", details)
					}
					time.Sleep(50 * time.Millisecond)
				}
				if err = s.db.QueryRow(ctx, `SELECT id FROM assets WHERE task_id=$1`, child).Scan(&assetID); err != nil {
					t.Fatal(err)
				}
				var detail Observation
				callAdminAPI(t, h, "GET", "/api/observations/"+assetID, adminCookie, nil, 200, &detail)
				if detail.Screenshot == nil || detail.Screenshot.State != state || detail.Screenshot.Width != 1280 || detail.Screenshot.Height != 720 || strings.Contains(detail.Evidence, `"png"`) {
					t.Fatalf("invalid persisted metadata: %+v", detail)
				}
				var browser struct {
					Browser webevidence.BrowserResult `json:"browser"`
				}
				if json.Unmarshal([]byte(detail.Evidence), &browser) != nil || (engine == "obscura") != strings.HasPrefix(browser.Browser.BrowserVersion, "Obscura/") || browser.Browser.Requests != 1 {
					t.Fatalf("renderer identity/accounting lost: %s", detail.Evidence)
				}
				if hits.Load() != 1 || permits.Load() != 1 {
					t.Fatalf("HTTP=%d permits=%d", hits.Load(), permits.Load())
				}
				for _, thumb := range []bool{false, true} {
					path := "/api/observations/" + assetID + "/screenshot"
					if thumb {
						path += "?thumbnail=true"
					}
					for _, authorized := range []bool{false, true} {
						request := httptest.NewRequest("GET", path, nil)
						if authorized {
							request.AddCookie(adminCookie)
						}
						response := httptest.NewRecorder()
						h.ServeHTTP(response, request)
						if !authorized {
							if response.Code != 401 {
								t.Fatalf("image was public: %d", response.Code)
							}
							continue
						}
						if response.Code != 200 || response.Header().Get("Cache-Control") != "private, no-store" {
							t.Fatalf("protected image: %d", response.Code)
						}
						img, err := png.Decode(bytes.NewReader(response.Body.Bytes()))
						if err != nil {
							t.Fatal(err)
						}
						width, height := 1280, 720
						if thumb {
							width, height = 240, 135
						}
						if img.Bounds().Dx() != width || img.Bounds().Dy() != height {
							t.Fatalf("image dimensions: %v", img.Bounds())
						}
						r, g, b, _ := img.At(width/2, height/2).RGBA()
						if g < 180*257 || r > 30*257 || b > 50*257 {
							t.Fatal("actual DOM background was not rendered")
						}
						if !thumb {
							if webevidence.SHA256(response.Body.Bytes()) != detail.Screenshot.SHA256 {
								t.Fatal("stored image hash changed")
							}
							if dir := os.Getenv("INTEGRATION_EVIDENCE_DIR"); dir != "" {
								if err := os.WriteFile(filepath.Join(dir, engine+"-"+state+".png"), response.Body.Bytes(), 0600); err != nil {
									t.Fatal(err)
								}
							}
						}
					}
				}
				// A real post-task heartbeat updates runtime readiness from the actual result.
				var status webevidence.BrowserCapability
				deadline = time.Now().Add(15 * time.Second)
				for {
					var spec []byte
					if err = s.db.QueryRow(ctx, `SELECT spec FROM workers WHERE instance_id='renderer-fixture'`).Scan(&spec); err != nil {
						t.Fatal(err)
					}
					status = webevidence.BrowserCapability{}
					if err = json.Unmarshal(spec, &status); err != nil {
						t.Fatal(err)
					}
					if status.Screenshot != nil && status.Screenshot.Ready && status.Screenshot.Version == browser.Browser.BrowserVersion {
						if status.Screenshot.UnavailableReason != "" {
							t.Fatalf("persisted stale runtime reason: %s", spec)
						}
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("post-task runtime heartbeat not recorded: %s", spec)
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Logf("engine=%s state=%s HTTP=%d permits=%d Requests=%d PNG=%dx%d SHA=%s capability=%+v", engine, state, hits.Load(), permits.Load(), browser.Browser.Requests, detail.Screenshot.Width, detail.Screenshot.Height, detail.Screenshot.SHA256, status.Screenshot)
				if dir := os.Getenv("INTEGRATION_EVIDENCE_DIR"); dir != "" {
					raw, _ := json.MarshalIndent(map[string]any{"observation": detail, "capability": status, "http": hits.Load(), "permits": permits.Load()}, "", "  ")
					if err = os.WriteFile(filepath.Join(dir, engine+"-"+state+".json"), raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if node := os.Getenv("INTEGRATION_UI_NODE"); node != "" {
					command := exec.Command(node, "docs/validation/obscura-integration/ui-screenshot.mjs")
					command.Dir = "../.."
					command.Env = append(os.Environ(), "INTEGRATION_UI_URL="+central.URL, "INTEGRATION_ASSET_ID="+assetID, "INTEGRATION_ENGINE="+engine, "INTEGRATION_STATE="+state)
					output, err := command.CombinedOutput()
					t.Logf("UI: %s", output)
					if err != nil {
						t.Fatal(err)
					}
				}
				query(`UPDATE tasks SET accepted_attempt_no=2 WHERE id='shot-parent'`)
				request := httptest.NewRequest("GET", "/api/observations/"+assetID+"/screenshot", nil)
				request.AddCookie(adminCookie)
				response := httptest.NewRecorder()
				h.ServeHTTP(response, request)
				if response.Code != 404 {
					t.Fatal("stale parent image remained visible")
				}
			})
		}
	}
}
