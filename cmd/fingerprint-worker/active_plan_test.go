package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestNonRootIndexedFanoutAndWildcard(t *testing.T) {
	var records []string
	for i := 0; i < 64; i++ {
		records = append(records, fmt.Sprintf(`{"id":"nonroot-%d","http":[{"method":"GET","path":["{{RootURL}}/path/%d"],"matchers":[{"type":"word","words":["fixture portal marker"]}]}]}`, i, i%4))
	}
	engine := fixtureEngine(t, `[]`, "["+strings.Join(records, ",")+"]", `{"fingerprint":[]}`)
	for _, mode := range []string{"", "fast-v1", "exhaustive-v1"} {
		t.Run("mode="+mode, func(t *testing.T) {
			var requests atomic.Int32
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fmt.Fprint(w, "fixture portal marker common wildcard")
			})
			input.WebScanOptions = &webevidence.WebScanOptions{Active: true, FingerprintMode: mode}
			matches, out, err := executeActive(engine, input)
			want := int32(4)
			if mode != "" {
				want += 2
			}
			if err != nil || !out.Complete || requests.Load() != want || len(matches) != 64 {
				t.Fatalf("err=%v requests=%d matches=%d result=%+v", err, requests.Load(), len(matches), out)
			}
			for _, match := range matches {
				if match.Candidate != (mode != "") {
					t.Fatalf("wildcard classification=%+v", match)
				}
			}
		})
	}
}

func TestSoft404DoesNotSuppressRealPathAndDynamicControl(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		var records []string
		for i := 0; i < 4; i++ {
			records = append(records, fmt.Sprintf(`{"id":"real-%d","http":[{"path":["{{BaseURL}}/path/%d"],"matchers":[{"type":"word","words":["real portal marker"]}]}]}`, i, i))
		}
		engine := fixtureEngine(t, `[]`, "["+strings.Join(records, ",")+"]", `{"fingerprint":[]}`)
		var request atomic.Int32
		input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
			n := request.Add(1)
			if strings.HasPrefix(r.URL.Path, "/.shen-missing-") {
				if dynamic {
					fmt.Fprintf(w, "real portal marker dynamic-%d", n)
				} else {
					fmt.Fprint(w, "ordinary wildcard body is long enough")
				}
				return
			}
			fmt.Fprint(w, "real portal marker distinctive")
		})
		input.WebScanOptions = &webevidence.WebScanOptions{Active: true, FingerprintMode: "fast-v1"}
		matches, out, err := executeActive(engine, input)
		if err != nil || !out.Complete || len(matches) != 4 {
			t.Fatalf("lost real path matches: err=%v result=%+v matches=%+v", err, out, matches)
		}
		for _, match := range matches {
			if match.Candidate {
				t.Fatal("downgraded a genuine distinct path")
			}
		}
	}
}

func TestFingerprintFrozenModeRejectsUnknown(t *testing.T) {
	if _, err := fingerprintMode(webevidence.MatchRequest{WebScanOptions: &webevidence.WebScanOptions{FingerprintMode: "typo"}}); err == nil {
		t.Fatal("accepted unknown mode")
	}
	for _, body := range []string{"", "HTTP/1.1 404 Not Found\r\n\r\nlong common wildcard text", "HTTP/1.1 200 OK\r\n\r\nshort"} {
		if soft404Signature([]byte(body), "/path") != "" {
			t.Fatal("weak wildcard signature")
		}
	}
}
