//go:build !passive_only

package fingerprinthub

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/chainreactors/neutron/operators"
	"github.com/chainreactors/neutron/protocols"
	neutronhttp "github.com/chainreactors/neutron/protocols/http"
	"github.com/chainreactors/utils/httputils"
)

// ResponseEvidence contains the full decoded response envelope, including the
// original status line and headers. It is never itself a product claim.
type ResponseEvidence struct {
	URL string
	Raw []byte
}

// EquivalentSimpleResponseTemplates proves equality of every response field
// read by the original matchers, including unmatched OR branches and negative
// matchers. Extractors, favicon associations, dynamic/context fields and unknown
// operators fail open. No body hash is accepted as product evidence equality.
func (engine *FingerPrintHubEngine) EquivalentSimpleResponseTemplates(content []byte, controls []ResponseEvidence, entryURL, responseURL string, wanted map[string]bool) map[string]bool {
	proved := make(map[string]bool)
	if len(controls) != 2 || engine.active == nil {
		return proved
	}
	actual, err := simpleResponseEvent(content, "", entryURL, responseURL)
	if err != nil {
		return proved
	}
	events := make([]protocols.InternalEvent, 0, 2)
	for _, control := range controls {
		event, err := simpleResponseEvent(control.Raw, "", entryURL, control.URL)
		if err != nil {
			return proved
		}
		events = append(events, event)
	}
	// Several thousand templates may share one path. Compare each complete
	// field once per response group, not once per subscribing matcher.
	equal := map[string]bool{}
	checked := map[string]bool{}
	fieldEqual := func(field string) bool {
		if !checked[field] {
			checked[field] = true
			value, exists := actual[field]
			equal[field] = exists
			for _, event := range events {
				other, ok := event[field]
				equal[field] = equal[field] && ok && reflect.DeepEqual(value, other)
			}
		}
		return equal[field]
	}
	for id, selected := range wanted {
		unit := engine.active.byID[id]
		if !selected || unit == nil || unit.passiveIndex < 0 {
			continue
		}
		requests := engine.webTemplates[unit.passiveIndex].requests
		if len(requests) != 1 || !requests[0].independent || requests[0].compiledOperators == nil {
			continue
		}
		req := requests[0]
		if len(req.Extractors) > 0 || len(req.compiledOperators.Extractors) > 0 || len(req.Matchers) == 0 {
			continue
		}
		valid := true
		for _, matcher := range req.Matchers {
			fields := responseMatcherFields(matcher)
			if len(fields) == 0 {
				valid = false
			}
			for _, field := range fields {
				valid = valid && fieldEqual(field)
			}
		}
		proved[id] = valid
	}
	return proved
}

func responseMatcherFields(m *operators.Matcher) []string {
	for _, word := range m.Words {
		if strings.ContainsAny(word, "{§") {
			return nil
		}
	}
	switch m.Type {
	case "status":
		return []string{"status_code"}
	case "word", "regex", "binary", "size":
	default:
		return nil
	}
	switch m.Part {
	case "", "body":
		return []string{"body"}
	case "header", "all_headers":
		return []string{"all_headers"}
	case "all":
		return []string{"body", "all_headers"}
	case "raw", "response", "status_code", "content_length", "title":
		return []string{m.Part}
	}
	return nil
}

func simpleResponseEvent(content []byte, hashes, entryURL, responseURL string) (protocols.InternalEvent, error) {
	reader := bufio.NewReader(bytes.NewReader(content))
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, err
	}
	// The envelope contains decoded bytes with original wire headers. Do not
	// run transfer decoding again or limit it to encoded Content-Length.
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	body = httputils.DecodeCharset(body, response.Header.Get("Content-Type"))
	request, err := http.NewRequest(http.MethodGet, responseURL, nil)
	if err != nil {
		return nil, err
	}
	event := neutronhttp.ResponseMatchEvent(request, response, entryURL, responseURL, body)
	if !strings.HasPrefix(strings.ToLower(response.Header.Get("Content-Type")), "image/") && !strings.HasSuffix(strings.ToLower(request.URL.Path), ".ico") {
		delete(event, "favicon_hash")
		if hashes != "" {
			event["favicon_hash"] = hashes
		}
	}
	return event, nil
}
