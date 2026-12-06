package fingerprinthub

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/fingers/resources"
	"github.com/chainreactors/utils/ahocorasick"
)

func TestPassiveIndexMatchesFullSourceEvaluation(t *testing.T) {
	engine, err := NewFingerPrintHubEngine(resources.FingerprinthubWebData, []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	engine.MatchDetailEnabled = true
	indexed := engine.webTemplateIndex
	all := ahocorasick.NewDualKeywordIndexBuilder()
	var words strings.Builder
	for i, template := range engine.webTemplates {
		all.AddFallback(i)
		for _, request := range template.requests {
			for _, matcher := range request.Matchers {
				for _, word := range matcher.Words {
					words.WriteString(word)
					words.WriteByte('\n')
				}
			}
		}
	}
	full := &TemplateKeywordIndex{dual: all.Build()}
	match := func(index *TemplateKeywordIndex, raw []byte, response string, icons [][]byte) []string {
		engine.webTemplateIndex = index
		var records []string
		engine.WebMatchWithIconsAtURL(raw, icons, "http://fixture.invalid/app?x=1", response, func(hash string, frame *common.Framework) {
			encoded, _ := json.Marshal(frame)
			records = append(records, hash+string(encoded))
		})
		return records
	}
	for _, page := range []string{"", "nginx WordPress Jenkins", "<title>Missing</title>NOT FOUND", "Server: different body", words.String()} {
		for _, response := range []string{"http://fixture.invalid/app?x=1", "http://fixture.invalid/", "http://fixture.invalid/app?x=2", "http://fixture.invalid/login"} {
			raw := []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n" + page)
			for _, icons := range [][][]byte{nil, {[]byte("associated-icon")}} {
				want, got := match(full, raw, response, icons), match(indexed, raw, response, icons)
				if !reflect.DeepEqual(want, got) {
					t.Fatalf("index changed source order/details: page=%d bytes response=%s hits=%d/%d", len(page), response, len(got), len(want))
				}
			}
		}
	}
}
