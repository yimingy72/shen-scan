package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestWAFCompactedParentFixtures(t *testing.T) {
	var fixtures []Observation
	for _, tc := range []struct{ name, body string }{
		{"long-json", `{"error":"blocked","padding":"` + strings.Repeat("x", 160<<10) + `"}`},
		{"small-json", `{"error":"blocked"}`},
		{"empty", ""},
	} {
		r := webevidence.Response{URL: "https://fixture.test/", Host: "fixture.test", ConnectIP: "127.0.0.1", StatusCode: 403, Headers: http.Header{"Content-Type": {"application/json"}, "Cf-Mitigated": {"challenge"}}, Body: []byte(tc.body), BodySHA256: webevidence.SHA256([]byte(tc.body)), DecodedBytes: len(tc.body), Completeness: "full"}
		probe := webevidence.ProbeResult{Response: r, Profile: webevidence.FullProfile}
		options := &webevidence.WebScanOptions{Screenshot: true}
		parent := webProbeObservation(Endpoint{URL: r.URL, IP: r.ConnectIP, WorkKey: tc.name}, probe, nil)
		parent = fullWebObservation(parent, probe, webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}, httpPayload{BrowserAssignment: webevidence.BrowserAssignment{WebScanOptions: options, WebBrowserProfile: webevidence.BrowserProfile}}, webevidence.EntryProgress{Complete: true})
		var stored struct {
			Probe webevidence.ProbeResult `json:"probe"`
		}
		if err := json.Unmarshal([]byte(parent.Evidence), &stored); err != nil {
			t.Fatal(err)
		}
		if len(stored.Probe.Response.Body) != 0 || stored.Probe.Response.BodyStorage != "hash_only" || stored.Probe.Response.BodySHA256 != r.BodySHA256 || stored.Probe.Response.DecodedBytes != len(tc.body) || parent.BodyExcerpt != tc.body[:min(len(tc.body), 128<<10)] {
			t.Fatal("actual Agent compaction changed parent body identity", tc.name)
		}
		if tc.name == "long-json" && (len(tc.body) != 163872 || r.BodySHA256 != "1816d0913f08c3451c2117947de42d355c1630092d868922fdae0e8b4f398c3d") {
			t.Fatal("independent-review input changed")
		}
		t.Logf("%s: decoded_bytes=%d excerpt_bytes=%d body_storage=%s parent_sha256=%s", tc.name, r.DecodedBytes, len(parent.BodyExcerpt), stored.Probe.Response.BodyStorage, r.BodySHA256)
		fixtures = append(fixtures, parent)
	}
	if file := os.Getenv("WAF_PARENT_FIXTURES"); file != "" {
		raw, err := json.Marshal(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
