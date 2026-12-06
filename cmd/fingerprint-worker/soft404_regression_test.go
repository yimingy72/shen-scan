package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"scanplatform/internal/webevidence"
)

const wildcardProductBody = "fixture portal marker common wildcard"

func soft404SeedRules() string {
	var rules []string
	for i := 0; i < 4; i++ {
		rules = append(rules, fmt.Sprintf(`{"id":"weak-%d","info":{"name":"WeakPortal-%d"},"http":[{"path":["{{RootURL}}/weak/%d"],"matchers":[{"type":"word","words":["fixture portal marker"]}]}]}`, i, i, i))
	}
	return strings.Join(rules, ",")
}

func TestSoft404PreservesOriginalProductEvidence(t *testing.T) {
	for _, mode := range []string{"fast-v1", "exhaustive-v1"} {
		for _, tc := range []struct{ name, matcher, extra, entry, controls string }{
			{"header", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]}`, "", "", ""},
			{"header-and-body", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]},{"type":"word","words":["fixture portal marker"]}`, `,"matchers-condition":"and"`, "", ""},
			{"header-or-body", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]},{"type":"word","words":["fixture portal marker"]}`, "", "", ""},
			{"header-extractor", `{"type":"word","words":["fixture portal marker"]}`, `,"extractors":[{"type":"regex","part":"header","regex":["X-Product: ([A-Za-z]+)"]}]`, "", ""},
			{"non-root-entry", `{"type":"word","words":["fixture portal marker"]}`, "", "/app", ""},
			{"dynamic-control", `{"type":"word","words":["fixture portal marker"]}`, "", "", "dynamic"},
			{"failed-control", `{"type":"word","words":["fixture portal marker"]}`, "", "", "failed"},
			{"second-control-differs", `{"type":"word","part":"header","words":["X-Product: AcmePortal"]}`, "", "", "one-header"},
			{"reflected-path", `{"type":"word","words":["/product"]}`, "", "", "reflected"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				path := "{{RootURL}}/product"
				if tc.entry != "" {
					path = "{{BaseURL}}"
				}
				hub := fmt.Sprintf(`[{"id":"product","info":{"name":"AcmePortal"},"http":[{"path":[%q],"matchers":[%s]%s}]},%s]`, path, tc.matcher, tc.extra, soft404SeedRules())
				engine := fixtureEngine(t, `[]`, hub, `{"fingerprint":[]}`)
				var controls atomic.Int32
				input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
					missing := strings.HasPrefix(r.URL.Path, "/.shen-missing-")
					if !missing && (r.URL.Path == "/product" || r.URL.Path == tc.entry) {
						w.Header().Set("X-Product", "AcmePortal")
					}
					if missing {
						n := controls.Add(1)
						switch tc.controls {
						case "dynamic":
							fmt.Fprintf(w, "%s nonce=%d", wildcardProductBody, n)
							return
						case "failed":
							w.WriteHeader(http.StatusServiceUnavailable)
						case "one-header":
							if n == 1 {
								w.Header().Set("X-Product", "AcmePortal")
							}
						}
					}
					if tc.controls == "reflected" {
						fmt.Fprint(w, wildcardProductBody+" "+r.URL.Path)
						return
					}
					fmt.Fprint(w, wildcardProductBody)
				})
				input.Active.EntryURL += tc.entry
				input.Response.URL = input.Active.EntryURL
				input.WebScanOptions = &webevidence.WebScanOptions{Active: true, FingerprintMode: mode}
				matches, out, err := executeActive(engine, input)
				if err != nil || !out.Complete || controls.Load() == 0 {
					t.Fatalf("soft404 fixture incomplete: %v %+v controls=%d", err, out, controls.Load())
				}
				found := false
				for _, match := range matches {
					if strings.EqualFold(match.Name, "AcmePortal") {
						found = true
						if match.Candidate || match.RuleID == "" || match.Source == "" || len(match.Evidence) == 0 {
							t.Fatalf("lost original product identity: %+v", match)
						}
					}
				}
				if !found {
					t.Fatal("original AcmePortal product missing")
				}
			})
		}
	}
}

func TestSoft404UnrelatedResponseCannotTaintChainHit(t *testing.T) {
	native := `[{"name":"NativePortal","rule":[{"send_data":"/weak/0","regexps":{"body":["never-match"]}},{"send_data":"/native-real","regexps":{"header":["x-product: acmeportal"]}}]}]`
	chain := `{"id":"chain","info":{"name":"ChainPortal"},"http":[{"path":["{{RootURL}}/weak/0"],"matchers":[{"type":"word","words":["fixture portal marker"]}]},{"path":["{{RootURL}}/chain-real"],"matchers":[{"type":"word","part":"header","words":["X-Product: AcmePortal"]}]}]}`
	engine := fixtureEngine(t, native, "["+soft404SeedRules()+","+chain+"]", `{"fingerprint":[]}`)
	for _, mode := range []string{"fast-v1", "exhaustive-v1"} {
		t.Run(mode, func(t *testing.T) {
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "-real") {
					w.Header().Set("X-Product", "AcmePortal")
				}
				fmt.Fprint(w, wildcardProductBody)
			})
			input.WebScanOptions = &webevidence.WebScanOptions{Active: true, FingerprintMode: mode}
			matches, out, err := executeActive(engine, input)
			if err != nil || !out.Complete {
				t.Fatalf("%v %+v", err, out)
			}
			seen := map[string]bool{}
			for _, match := range matches {
				seen[strings.ToLower(match.Name)] = true
				wantCandidate := strings.HasPrefix(strings.ToLower(match.Name), "weakportal-")
				if match.Candidate != wantCandidate || match.RuleID == "" {
					t.Fatalf("unrelated response polluted product: %+v", match)
				}
			}
			for _, name := range []string{"NativePortal", "ChainPortal", "WeakPortal-0"} {
				if !seen[strings.ToLower(name)] {
					t.Fatalf("missing product %s", name)
				}
			}
		})
	}
}
