package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/productcatalog"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

// Exercise the actual frozen-package helper output through the production
// nuclei_products.go derivation, including original identities and PoC bindings.
func TestPostgresSoft404ProductEvidenceToNuclei(t *testing.T) {
	binary := os.Getenv("TEST_FINGERPRINT_BINARY")
	if binary == "" {
		t.Skip("set TEST_FINGERPRINT_BINARY to the built fingerprint helper")
	}
	server, _ := newPolicyTestServer(t, "soft404_nuclei")
	const body = "fixture portal marker common wildcard"
	for _, tc := range []struct{ name, matchers, extra, entry, controls string }{
		{"header", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]}`, "", "", ""},
		{"header-and-body", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]},{"type":"word","words":["fixture portal marker"]}`, `,"matchers-condition":"and"`, "", ""},
		{"header-or-body", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]},{"type":"word","words":["fixture portal marker"]}`, "", "", ""},
		{"header-extractor", `{"type":"word","words":["fixture portal marker"]}`, `,"extractors":[{"type":"regex","part":"header","regex":["X-Product: ([A-Za-z]+)"]}]`, "", ""},
		{"non-root-entry", `{"type":"word","words":["fixture portal marker"]}`, "", "/app", ""},
		{"dynamic-control", `{"type":"word","words":["fixture portal marker"]}`, "", "", "dynamic"},
		{"failed-control", `{"type":"word","words":["fixture portal marker"]}`, "", "", "failed"},
		{"second-control-header-differs", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]}`, "", "", "one-header"},
		{"mixed-chain", "", "", "", ""},
	} {
		for _, mode := range []string{"fast-v1", "exhaustive-v1"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				var controls atomic.Int32
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					missing := strings.HasPrefix(r.URL.Path, "/.shen-missing-")
					if !missing && (r.URL.Path == "/product" || strings.HasSuffix(r.URL.Path, "-real")) {
						w.Header().Set("X-Product", "AcmePortal")
					}
					if missing {
						n := controls.Add(1)
						switch tc.controls {
						case "dynamic":
							fmt.Fprintf(w, "%s nonce=%d", body, n)
							return
						case "failed":
							w.WriteHeader(http.StatusServiceUnavailable)
						case "one-header":
							if n == 1 {
								w.Header().Set("X-Product", "AcmePortal")
							}
						}
					}
					fmt.Fprint(w, body)
				}))
				defer target.Close()
				admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "Bearer synthetic-soft404-admission" {
						t.Error("missing fixture admission identity")
					}
					fmt.Fprint(w, `{"valid_for_ms":1000,"waited_ms":0}`)
				}))
				defer admission.Close()
				var records []string
				for i := 0; i < 4; i++ {
					records = append(records, fmt.Sprintf(`{"id":"seed-%d","http":[{"path":["{{RootURL}}/seed/%d"],"matchers":[{"type":"word","words":["never-match"]}]}]}`, i, i))
				}
				native := `[]`
				want := map[string]bool{"AcmePortal": false}
				if tc.name == "mixed-chain" {
					native = `[{"name":"NativePortal","rule":[{"send_data":"/weak","regexps":{"body":["never-match"]}},{"send_data":"/native-real","regexps":{"header":["x-product: acmeportal"]}}]}]`
					records = append(records,
						`{"id":"weak","info":{"name":"WeakPortal"},"http":[{"path":["{{RootURL}}/weak"],"matchers":[{"type":"word","words":["fixture portal marker"]}]}]}`,
						`{"id":"chain","info":{"name":"ChainPortal"},"http":[{"path":["{{RootURL}}/weak"],"matchers":[{"type":"word","words":["fixture portal marker"]}]},{"path":["{{RootURL}}/chain-real"],"matchers":[{"type":"word","part":"header","words":["X-Product: AcmePortal"]}]}]}`)
					want = map[string]bool{"NativePortal": false, "ChainPortal": false, "WeakPortal": true}
				} else {
					path := "{{RootURL}}/product"
					if tc.entry != "" {
						path = "{{BaseURL}}"
					}
					records = append(records, fmt.Sprintf(`{"id":"product","info":{"name":"AcmePortal"},"http":[{"path":[%q],"matchers":[%s]%s}]}`, path, tc.matchers, tc.extra))
				}
				packageBytes := soft404TestBundle(t, ctx, binary, native, "["+strings.Join(records, ",")+"]")
				file := filepath.Join(t.TempDir(), "frozen.json")
				if err := os.WriteFile(file, packageBytes, 0600); err != nil {
					t.Fatal(err)
				}
				entry := target.URL + tc.entry
				parsed, _ := url.Parse(entry)
				options := &webevidence.WebScanOptions{Active: true, FingerprintMode: mode}
				input := webevidence.MatchRequest{ID: "soft404-fixture", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, ExpectedBundle: fb.Digest(packageBytes), WebScanOptions: options,
					Response: webevidence.Response{URL: entry, StatusCode: 200, Completeness: "full", Body: []byte("unrecognized seed")},
					Active:   &webevidence.ActiveRequest{EntryURL: entry, ConnectIP: "127.0.0.1", Host: parsed.Host, Deadline: time.Now().Add(20 * time.Second), MaxRequests: 64, SegmentMaxRequests: 64, AdmissionURL: admission.URL, AdmissionToken: "synthetic-soft404-admission", TimeoutMillis: 2000}}
				encoded, _ := json.Marshal(input)
				command := exec.CommandContext(ctx, binary, "--bundle-file", file)
				command.Env = soft404HelperEnvironment()
				command.Stdin = bytes.NewReader(append(encoded, '\n'))
				var stderr bytes.Buffer
				command.Stderr = &stderr
				raw, err := command.Output()
				if err != nil {
					t.Fatalf("helper: %v %s", err, stderr.String())
				}
				var result webevidence.MatchResult
				if err := json.Unmarshal(raw, &result); err != nil || result.Protocol != input.Protocol || result.ID != input.ID || result.Bundle != input.ExpectedBundle || result.Error != "" || result.Active == nil || !result.Active.Complete || controls.Load() == 0 {
					t.Fatalf("incomplete helper evidence: %v %+v controls=%d", err, result, controls.Load())
				}
				technologies := make([]Technology, 0, len(result.Matches))
				seen := map[string]bool{}
				for _, match := range result.Matches {
					for product, candidate := range want {
						if !strings.EqualFold(match.Name, product) {
							continue
						}
						if match.Candidate != candidate || match.RuleID == "" || match.Source == "" || len(match.Evidence) == 0 {
							t.Fatalf("product evidence changed: %+v", match)
						}
						seen[product] = true
					}
					technologies = append(technologies, Technology{Name: match.Name, Version: match.Version, RuleID: match.RuleID, Evidence: string(match.Evidence), Candidate: match.Candidate, CandidateReason: match.CandidateReason})
				}
				for product := range want {
					if !seen[product] {
						t.Fatalf("missing original product %s", product)
					}
				}
				var rules []rulelib.Rule
				for product := range want {
					rule, err := rulelib.ParseNucleiOriginal(fmt.Sprintf("id: soft404-%s\ninfo:\n  name: Local exposure\n  author: fixture\n  severity: low\n  tags: cve-2026-12345\n  metadata:\n    product: %s\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/exposure\"]\n    matchers:\n      - type: word\n        words: [\"synthetic-exposure\"]\n", strings.ToLower(product), product))
					if err != nil {
						t.Fatal(err)
					}
					rule.Enabled = true
					rules = append(rules, rule)
				}
				assertSoft404NucleiDerivation(t, server, options, entry, technologies, rules, want)
			})
		}
	}
}

func soft404HelperEnvironment() []string {
	return []string{"NO_COLOR=1", "GOMAXPROCS=1", "GOMEMLIMIT=256MiB"}
}

func soft404TestBundle(t *testing.T, ctx context.Context, binary, native, hub string) []byte {
	t.Helper()
	compress := func(data string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(data))
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	input := fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{
		"resources/fingers_http.json.gz": compress(native), "resources/fingerprinthub_web.json.gz": compress(hub), "resources/ehole.json.gz": compress(`{"fingerprint":[]}`), "resources/goby.json.gz": compress(`[]`), "resources/aliases.yaml": []byte(`[]`)}}
	encoded, _ := json.Marshal(input)
	command := exec.CommandContext(ctx, binary, "--prepare-bundle")
	command.Env = soft404HelperEnvironment()
	command.Stdin = bytes.NewReader(encoded)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	result, err := command.Output()
	if err != nil {
		t.Fatalf("prepare frozen fixture: %v %s", err, stderr.String())
	}
	return result
}

func assertSoft404NucleiDerivation(t *testing.T, s *Server, options *webevidence.WebScanOptions, entry string, technologies []Technology, rules []rulelib.Rule, want map[string]bool) {
	t.Helper()
	ctx := context.Background()
	runID, parentID := newID(), newID()
	ep := taskEndpoint{IP: "127.0.0.1", URL: entry, WorkKey: "soft404-entry"}
	payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "web_enrichment_profile": webevidence.EnrichmentProfile})
	snapshot := ruleSnapshot{POC: rules, POCPolicy: "fingerprint", WebScanOptions: options}
	frozen, _ := json.Marshal(snapshot)
	if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,poc_enabled,rules_snapshot) VALUES($1,'soft404 regression','[]','{http}','running',true,$2)`, runID, frozen); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,derived_key,target_key) VALUES($1,$2,'http',$3,'leased',1,'parent','owned-soft404')`, parentID, runID, payload); err != nil {
		t.Fatal(err)
	}
	observation, _ := json.Marshal(Observation{Kind: "http", Target: entry, IP: ep.IP, URL: entry, WorkKey: ep.WorkKey, StatusCode: 200, Coverage: "complete", Technologies: technologies})
	if _, err := s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES($1,$2,$3,1,0,0,'owned-soft404',$4)`, newID(), runID, parentID, observation); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = deriveFingerprintPOCTasks(ctx, tx, parentID, runID, 1, "http", "owned-soft404", snapshot); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query(ctx, `SELECT payload FROM tasks WHERE run_id=$1 AND type='poc'`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	derived := map[string]bool{}
	expectedRules := map[string]rulelib.Rule{}
	for _, rule := range rules {
		for _, product := range rule.AppliesTo {
			expectedRules[productcatalog.ID(product)] = rule
		}
	}
	expectedEndpoint, _ := url.Parse(entry)
	if expectedEndpoint.Path == "" {
		expectedEndpoint.Path = "/"
	}
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var p struct {
			Endpoint   taskEndpoint   `json:"endpoint"`
			Rules      []rulelib.Rule `json:"rules"`
			Products   []string       `json:"matched_products"`
			Reason     string         `json:"trigger_reason"`
			SourceTask string         `json:"source_task_id"`
			Attempt    int            `json:"source_attempt_no"`
		}
		if json.Unmarshal(raw, &p) != nil || len(p.Rules) != 1 || p.Rules[0].Nuclei == nil || p.Rules[0].Nuclei.ContentSHA256 == "" || len(p.Products) != 1 || p.Reason != "http_technology" || p.SourceTask != parentID || p.Attempt != 1 || p.Endpoint.URL != expectedEndpoint.String() {
			t.Fatalf("invalid Nuclei product dispatch: %s", raw)
		}
		expected := expectedRules[productcatalog.ID(p.Products[0])]
		if p.Rules[0].ID != expected.ID || expected.Nuclei == nil || p.Rules[0].Nuclei.ContentSHA256 != expected.Nuclei.ContentSHA256 {
			t.Fatalf("wrong frozen PoC for product %s", p.Products[0])
		}
		derived[productcatalog.ID(p.Products[0])] = true
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for product, candidate := range want {
		if derived[productcatalog.ID(product)] == candidate {
			t.Fatalf("product %s candidate=%v incorrectly derived=%v", product, candidate, derived)
		}
	}
}
