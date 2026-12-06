package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/goby"
	"github.com/chainreactors/fingers/resources"
	"scanplatform/internal/webevidence"
)

func TestGobyCandidatesPreserveBooleanSemantics(t *testing.T) {
	custom := []byte(`[
	{"name":"positive","logic":"a && b","rule":[{"label":"a","feature":"overlapping","is_equal":true},{"label":"b","feature":"lapping","is_equal":true}]},
	{"name":"negative","logic":"a","rule":[{"label":"a","feature":"absent","is_equal":false}]},
	{"name":"negation","logic":"!a || b","rule":[{"label":"a","feature":"short","is_equal":true},{"label":"b","feature":"例子产品","is_equal":true}]},
	{"name":"double-negative","logic":"!a","rule":[{"label":"a","feature":"token","is_equal":false}]},
	{"name":"empty","logic":"a","rule":[{"label":"a","feature":"","is_equal":true}]},
	{"name":"short","logic":"a || b","rule":[{"label":"a","feature":"x","is_equal":true},{"label":"b","feature":"rdp","is_equal":true}]}
	]`)
	for _, data := range [][]byte{custom, resources.GobyData} {
		engine, err := goby.NewGobyEngine(data)
		if err != nil {
			t.Fatal(err)
		}
		texts := []string{"", "not a product", "overlapping", "absent", "token short x", "词例子产品尾", "WordPress rdp", "Microsoft WordPress", "abcd overlap only"}
		var all strings.Builder
		for i, finger := range engine.Fingers {
			for _, rule := range finger.Rule {
				all.WriteString(rule.Feature)
				all.WriteByte('\n')
				if i%97 == 0 {
					texts = append(texts, rule.Feature)
				}
			}
		}
		texts = append(texts, all.String())
		for _, raw := range texts {
			raw = strings.ToLower(raw)
			want := gobyHitRecords(engine.Fingers, raw)
			if got := gobyHitRecords(engine.Candidates(raw), raw); !reflect.DeepEqual(got, want) {
				t.Fatalf("candidate filter changed original source hits for %d bytes: got=%d want=%d", len(raw), len(got), len(want))
			}
		}
		var readers sync.WaitGroup
		for i := 0; i < 8; i++ {
			readers.Add(1)
			go func() { defer readers.Done(); _ = engine.Candidates("overlapping rdp 例子产品") }()
		}
		readers.Wait()
	}
}

func gobyHitRecords(fs []*goby.GobyFinger, raw string) []string {
	var hits []string
	for _, f := range fs {
		if frame := f.Match(raw); frame != nil {
			encoded, _ := json.Marshal(frame)
			hits = append(hits, f.SourceHash+string(encoded))
		}
	}
	return hits
}

func TestHTTPOnlyEngineRetainsHTTPIdentitiesAndResults(t *testing.T) {
	pages := []string{"WordPress /wp-includes/", "<title>Welcome to nginx!</title>", "Jenkins", "rdp", "Microsoft", "", "<title>Missing</title>not found"}
	full, err := fingers.NewEngine(engines...)
	if err != nil {
		t.Fatal(err)
	}
	full.EnableMatchDetail()
	unitIDs := func(e *fingers.Engine) []string {
		var ids []string
		for _, u := range activeUnits(e) {
			ids = append(ids, u.id+u.hash+u.name)
		}
		return ids
	}
	matchPages := func(e *fingers.Engine) [][]webevidence.Match {
		var results [][]webevidence.Match
		for _, body := range pages {
			matches, err := match(e, webevidence.MatchRequest{Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{"Server": {"nginx"}}, Body: []byte(body)}})
			if err != nil {
				t.Fatal(err)
			}
			results = append(results, matches)
		}
		return results
	}
	ids, results := unitIDs(full), matchPages(full)
	full = nil
	runtime.GC()
	httpOnly, err := fingers.NewHTTPEngine(engines...)
	if err != nil {
		t.Fatal(err)
	}
	httpOnly.EnableMatchDetail()
	if len(httpOnly.Fingers().SocketFingers) != 0 {
		t.Fatal("HTTP worker loaded service-only socket rules")
	}
	if !reflect.DeepEqual(ids, unitIDs(httpOnly)) || !reflect.DeepEqual(results, matchPages(httpOnly)) {
		t.Fatal("HTTP-only loading changed frozen HTTP identities or detailed matches")
	}
}
