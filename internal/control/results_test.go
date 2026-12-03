package control

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResultQueriesListPerformanceAndDetailFidelity(t *testing.T) {
	// Paginated HTTP list query must strip heavy packet/evidence fields.
	for _, field := range []string{"'request_raw'", "'response_raw'", "'body_excerpt'", "'headers'", "'evidence'", "'http_progress'"} {
		if !strings.Contains(httpResultPageQuery, "-"+field) {
			t.Fatalf("httpResultPageQuery missing heavy field projection strip %s", field)
		}
	}

	// Detail serialization must preserve full request_raw, response_raw (including
	// raw headers and >192KiB UTF-8 body), body_excerpt, and evidence.
	largeCN := strings.Repeat("应付职工薪酬", 40000) // ~720KB > 192KiB
	rawResp := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + largeCN
	evidence := `{"probe":{"execution_profile":"web-full-v2","redirects":[{"from_url":"http://60.205.145.231/","to_url":"https://60.205.145.231/","status_code":301,"outcome":"followed","attempt_index":0}],"attempts":[{"url":"https://60.205.145.231/","status_code":200,"body":"5bqU5LuY6IGM5bel6Jaq6YWs","body_storage":"inline"}]}}`
	orig := Asset{
		ID:    "obs-1",
		RunID: "run-1",
		Observation: Observation{
			Kind:        "http",
			URL:         "https://60.205.145.231/",
			StatusCode:  200,
			RequestRaw:  "GET / HTTP/1.1\r\nHost: 60.205.145.231\r\n\r\n",
			ResponseRaw: rawResp,
			BodyExcerpt: largeCN[:12000],
			Evidence:    evidence,
		},
	}
	encoded, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Asset
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RequestRaw != orig.RequestRaw || decoded.ResponseRaw != orig.ResponseRaw || decoded.BodyExcerpt != orig.BodyExcerpt || decoded.Evidence != orig.Evidence {
		t.Fatal("observation detail round-trip lost packet or evidence fields")
	}
}
