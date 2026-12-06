package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chainreactors/fingers/fingerprinthub"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/utils/encode"
	"gopkg.in/yaml.v3"
	"scanplatform/internal/webevidence"
)

func TestActiveBodyfulGETCannotSeedBodylessGET(t *testing.T) {
	for _, framing := range []string{"content-length", "unknown-length", "chunked"} {
		t.Run(framing, func(t *testing.T) {
			var hits atomic.Int64
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Header.Get("Accept-Encoding") != "" {
					t.Error("capture added gzip negotiation")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if len(body) > 0 {
					if string(body) != "request-state" {
						t.Errorf("body was not restored: %q", body)
					}
					fmt.Fprint(w, "body-present")
				} else {
					fmt.Fprint(w, "anonymous")
				}
			})
			target, _ := url.Parse(input.Active.EntryURL)
			transport, err := newActiveTransport(context.Background(), input, target)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.close()
			unit := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
			request, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+"/variant", strings.NewReader("request-state"))
			if framing != "content-length" {
				request.ContentLength = 0
				request.GetBody = nil
				if framing == "chunked" {
					request.ContentLength = -1
					request.TransferEncoding = []string{"chunked"}
				}
			}
			response, err := unit.RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != "body-present" {
				t.Fatalf("bodyful response=%q err=%v", body, err)
			}
			_, evidence := transport.snapshot()
			if len(evidence) != 1 {
				t.Fatalf("evidence count=%d", len(evidence))
			}
			packet, err := http.ReadRequest(bufio.NewReader(strings.NewReader(evidence[0].RequestRaw)))
			if err != nil {
				t.Fatal(err)
			}
			if framing == "content-length" && packet.ContentLength != int64(len("request-state")) {
				t.Errorf("missing Content-Length: %q", evidence[0].RequestRaw)
			}
			if framing != "content-length" && len(packet.TransferEncoding) == 0 {
				t.Errorf("missing chunked framing: %q", evidence[0].RequestRaw)
			}
			captured, err := io.ReadAll(packet.Body)
			packet.Body.Close()
			if err != nil || string(captured) != "request-state" || completeActiveGET(evidence[0]) {
				t.Fatalf("bodyful evidence misclassified: %q, body=%q err=%v", evidence[0].RequestRaw, captured, err)
			}
			input.Active.Responses = evidence
			// A new segment may reuse retained evidence only after the preceding
			// segment closes its sockets and releases its actual-IP lease.
			if !transport.close() {
				t.Fatal("preceding segment did not prove physical socket closure")
			}
			next, err := newActiveTransport(context.Background(), input, target)
			if err != nil {
				t.Fatal(err)
			}
			defer next.close()
			request, _ = http.NewRequest(http.MethodGet, input.Active.EntryURL+"/variant", nil)
			response, err = (&activeUnitTransport{activeTransport: next, cacheEnabled: true}).RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err = io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != "anonymous" || hits.Load() != 2 {
				t.Fatalf("bodyful GET seeded a plain GET: body=%q hits=%d err=%v", body, hits.Load(), err)
			}
		})
	}
}

func TestActiveTemplateBodyEvidenceCannotSeedPlainGET(t *testing.T) {
	for _, framing := range []string{"content-length", "chunked"} {
		t.Run(framing, func(t *testing.T) {
			var hits atomic.Int64
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if len(body) > 0 {
					if string(body) != "request-state" {
						t.Errorf("wrong template body: %q", body)
					}
					fmt.Fprint(w, "body-present")
				} else {
					fmt.Fprint(w, "anonymous")
				}
			})
			block := map[string]any{"method": "GET", "path": []string{"{{BaseURL}}/variant"}, "body": "request-state"}
			if framing == "content-length" {
				block = map[string]any{"raw": []string{"GET /variant HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: 13\r\n\r\nrequest-state"}}
			}
			block["matchers"] = []any{map[string]any{"type": "word", "words": []string{"body-present"}}}
			records, err := json.Marshal([]any{map[string]any{"id": "body-get", "http": []any{block}}})
			if err != nil {
				t.Fatal(err)
			}
			bodyEngine := fixtureEngine(t, `[]`, string(records), `{"fingerprint":[]}`)
			matches, out, err := executeActive(bodyEngine, input)
			if err != nil || !out.Complete || len(out.Responses) != 1 || len(matches) != 1 {
				t.Fatalf("body template: matches=%v out=%+v err=%v", matches, out, err)
			}
			if completeActiveGET(out.Responses[0]) {
				t.Fatalf("body template was bodyless: %q", out.Responses[0].RequestRaw)
			}
			packet, err := http.ReadRequest(bufio.NewReader(strings.NewReader(out.Responses[0].RequestRaw)))
			if err != nil {
				t.Fatal(err)
			}
			if framing == "content-length" && packet.ContentLength != 13 {
				t.Errorf("missing template Content-Length: %q", out.Responses[0].RequestRaw)
			}
			if framing == "chunked" && len(packet.TransferEncoding) == 0 {
				t.Errorf("missing template chunk framing: %q", out.Responses[0].RequestRaw)
			}
			packet.Body.Close()
			input.Active.Responses = out.Responses
			plainEngine := fixtureEngine(t, `[]`, `[{"id":"plain-get","http":[{"method":"GET","path":["{{BaseURL}}/variant"],"matchers":[{"type":"word","words":["anonymous"]}]}]}]`, `{"fingerprint":[]}`)
			matches, next, err := executeActive(plainEngine, input)
			if err != nil || !next.Complete || len(matches) != 1 || next.Requests != 1 || hits.Load() != 2 {
				t.Fatalf("body evidence replayed for a plain template: matches=%v out=%+v hits=%d err=%v", matches, next, hits.Load(), err)
			}
		})
	}
}

func TestActiveCompleteGETRejectsUnframedTrailingBytes(t *testing.T) {
	for _, length := range []string{"", "Content-Length: 0\r\n"} {
		for _, trailing := range []string{"", "request-state", " ", "\r\n", strings.Repeat("x", 8192), "GET /next HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"} {
			evidence := webevidence.Response{StatusCode: 200, Completeness: "full", RequestRaw: "GET /variant HTTP/1.1\r\nHost: fixture.invalid\r\n" + length + "\r\n" + trailing}
			if got := completeActiveGET(evidence); got != (trailing == "") {
				t.Errorf("Content-Length=%q trailing=%q complete=%v", length, trailing, got)
			}
		}
	}
}

// Permanent regressions from the independent Workstream A review.
func TestActiveBatchNonRootEntry(t *testing.T) {
	record := `{"id":"app-root","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["app-token"]}]}]}`
	engine := fixtureEngine(t, `[]`, `[`+record+`]`, `{"fingerprint":[]}`)
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "app-token") })
	input.Active.EntryURL += "/app"
	matches, out, err := executeActive(engine, input)
	var ref templates.Template
	if err := yaml.Unmarshal([]byte(record), &ref); err != nil {
		t.Fatal(err)
	}
	if err := ref.Compile(&protocols.ExecuterOptions{Options: &protocols.Options{Timeout: 1}}); err != nil {
		t.Fatal(err)
	}
	result, refErr := ref.ExecuteWithContextAndTransport(context.Background(), input.Active.EntryURL, nil, http.DefaultTransport)
	refMatched := result != nil && result.Matched
	t.Logf("batch matches=%d complete=%v errors=%v err=%v; neutron matched=%v err=%v", len(matches), out.Complete, out.Errors, err, refMatched, refErr)
	if err != nil || refErr != nil || !refMatched || !out.Complete || len(matches) != 1 {
		t.Fatal("non-root batch deviates from neutron")
	}
}

func TestActiveBatchResolvedURLGroupsAndRetainedEvidence(t *testing.T) {
	engine := fixtureEngine(t, `[]`, `[
{"id":"plain","http":[{"method":"GET","path":["{{BaseURL}}"],"matchers":[{"type":"word","words":["plain-token"]}]}]},
{"id":"slash","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["slash-token"]}]}]}
]`, `{"fingerprint":[]}`)
	for _, retained := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(retained), func(t *testing.T) {
			var hits atomic.Int64
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				switch r.URL.Path {
				case "/app":
					fmt.Fprint(w, "plain-token")
				case "/app/":
					fmt.Fprint(w, "slash-token")
				default:
					t.Errorf("wrong URL: %s", r.URL)
				}
			})
			input.Active.EntryURL += "/app"
			for i, u := range engine.FingerPrintHub().HTTPTemplates() {
				if i >= retained {
					break
				}
				r, err := engine.FingerPrintHub().SimpleRootRequest(context.Background(), u.ID, input.Active.EntryURL)
				if err != nil {
					t.Fatal(err)
				}
				packet, err := httputil.DumpRequest(r, true)
				if err != nil {
					t.Fatal(err)
				}
				body := "plain-token"
				if strings.HasSuffix(r.URL.Path, "/") {
					body = "slash-token"
				}
				input.Active.Responses = append(input.Active.Responses, webevidence.Response{URL: r.URL.String(), StatusCode: 200, Completeness: "full", RequestRaw: string(packet), Body: []byte(body)})
			}
			matches, out, err := executeActive(engine, input)
			if err != nil || !out.Complete || len(matches) != 2 || out.Requests != 2-retained || hits.Load() != int64(2-retained) {
				t.Fatalf("resolved groups: matches=%v out=%+v hits=%d err=%v", matches, out, hits.Load(), err)
			}
		})
	}
}

func TestActiveRetainedHeaderIdentity(t *testing.T) {
	for _, name := range []string{"Accept", "User-Agent", "Accept-Encoding", "Connection"} {
		for _, exact := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exact=%v", name, exact), func(t *testing.T) {
				var hits atomic.Int64
				input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "fresh") })
				target, _ := url.Parse(input.Active.EntryURL)
				seed, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+"/variant", nil)
				seed.Header.Set(name, "seed-value")
				if name != "User-Agent" {
					seed.Header.Set("User-Agent", "Go-http-client/1.1")
				}
				packet, err := httputil.DumpRequest(seed, true)
				if err != nil {
					t.Fatal(err)
				}
				input.Active.Responses = []webevidence.Response{{URL: seed.URL.String(), StatusCode: 200, Completeness: "full", Body: []byte("seed"), Headers: http.Header{"Vary": {name}}, RequestRaw: string(packet)}}
				transport, err := newActiveTransport(context.Background(), input, target)
				if err != nil {
					t.Fatal(err)
				}
				defer transport.close()
				request, _ := http.NewRequest(http.MethodGet, seed.URL.String(), nil)
				value := "fresh-value"
				if exact {
					value = "seed-value"
				}
				request.Header.Set(name, value)
				unit := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
				response, err := unit.RoundTrip(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				wantBody, wantHits := "fresh", int64(1)
				if exact {
					wantBody, wantHits = "seed", 0
				}
				if string(body) != wantBody || hits.Load() != wantHits {
					t.Fatalf("body=%q hits=%d", body, hits.Load())
				}
			})
		}
	}
}

func TestActiveRootEvidenceCannotBypassHeadersOrVary(t *testing.T) {
	engine := fixtureEngine(t, `[]`, `[{"id":"root","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["fresh-token"]}]}]}]`, `{"fingerprint":[]}`)
	for _, vary := range []string{"Accept", "*"} {
		t.Run(vary, func(t *testing.T) {
			var hits atomic.Int64
			input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Vary", vary)
				fmt.Fprint(w, "fresh-token")
			})
			r, err := engine.FingerPrintHub().SimpleRootRequest(context.Background(), engine.FingerPrintHub().HTTPTemplates()[0].ID, input.Active.EntryURL)
			if err != nil {
				t.Fatal(err)
			}
			if vary != "*" {
				r.Header.Set("Accept", "application/json")
			}
			packet, err := httputil.DumpRequest(r, true)
			if err != nil {
				t.Fatal(err)
			}
			input.Active.Responses = []webevidence.Response{{URL: r.URL.String(), StatusCode: 200, Completeness: "full", Headers: http.Header{"Vary": {vary}}, Body: []byte("seed-json"), RequestRaw: string(packet)}}
			matches, out, err := executeActive(engine, input)
			if err != nil || !out.Complete || len(matches) != 1 || hits.Load() != 1 {
				t.Fatalf("root reused wrong representation: matches=%v out=%+v hits=%d err=%v", matches, out, hits.Load(), err)
			}
		})
	}
}

func TestActiveVaryStarNeverReplays(t *testing.T) {
	var hits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Vary", "*")
		fmt.Fprint(w, "fresh")
	})
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	for i := 0; i < 2; i++ {
		r, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL, nil)
		response, err := u.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if hits.Load() != 2 {
		t.Fatalf("Vary:* wire requests=%d", hits.Load())
	}
}

func TestHubBatchExecutionDependentMatchersFallBack(t *testing.T) {
	for _, matcher := range []string{
		`{"type":"dsl","dsl":["status_code == 200"]}`,
		`{"type":"word","part":"request","words":["GET"]}`,
		`{"type":"word","part":"tls_version","words":["TLS"]}`,
		`{"type":"word","words":["{{BaseURL}}"]}`,
	} {
		t.Run(matcher, func(t *testing.T) {
			hub, err := fingerprinthub.NewFingerPrintHubEngine([]byte(`[{"id":"execution","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[`+matcher+`]}]}]`), []byte("[]"))
			if err != nil {
				t.Fatal(err)
			}
			if hub.IsSimpleRootTemplate(hub.HTTPTemplates()[0].ID) {
				t.Fatal("execution-dependent matcher entered the response-only batch")
			}
		})
	}
}

func TestActiveSeedHeaderIdentity(t *testing.T) {
	var hits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "fresh-html")
	})
	target, _ := url.Parse(input.Active.EntryURL)
	input.Active.Responses = []webevidence.Response{{URL: input.Active.EntryURL + "/variant", StatusCode: 200, Completeness: "full", Body: []byte("seed-json"), Headers: http.Header{"Vary": {"Accept"}}, RequestRaw: "GET /variant HTTP/1.1\r\nHost: " + target.Host + "\r\nAccept: application/json\r\n\r\n"}}
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	u := &activeUnitTransport{activeTransport: transport, cacheEnabled: true}
	request, _ := http.NewRequest(http.MethodGet, input.Active.EntryURL+"/variant", nil)
	request.Header.Set("Accept", "text/html")
	response, err := u.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	t.Logf("body=%q wire hits=%d", body, hits.Load())
	if string(body) != "fresh-html" || hits.Load() != 1 {
		t.Fatal("reused incompatible seed headers")
	}
}

func TestHubBatchResponseEventParity(t *testing.T) {
	first, second := []byte("icon-first"), []byte("icon-second")
	h1, h2 := encode.Mmh3Hash32(first), encode.Mmh3Hash32(second)
	cases := []struct {
		name, matchers, condition, body string
		headers                         http.Header
		icons                           [][]byte
	}{
		{name: "title", matchers: `[{"type":"word","part":"title","words":["AppTitle"]}]`, body: "<html><title>AppTitle</title></html>"},
		{name: "cookie", matchers: `[{"type":"word","part":"sid","words":["app-token"]}]`, body: "nothing", headers: http.Header{"Set-Cookie": {"sid=app-token; Path=/"}}},
		{name: "all-boundary", matchers: `[{"type":"word","part":"all","words":["prefixA-App"]}]`, body: "prefix", headers: http.Header{"A-App": {"present"}}},
		{name: "two-icon-and", matchers: fmt.Sprintf(`[{"type":"favicon","hash":[%q,%q],"condition":"and"}]`, h1, h2), icons: [][]byte{first, second}},
		{name: "negative-other-icon", matchers: fmt.Sprintf(`[{"type":"favicon","hash":[%q],"negative":true}]`, h1), icons: [][]byte{first, second}},
		{name: "image-body-favicon", matchers: fmt.Sprintf(`[{"type":"favicon","hash":[%q]}]`, h1), body: string(first), headers: http.Header{"Content-Type": {"image/x-icon"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var matchers []any
			if err := json.Unmarshal([]byte(c.matchers), &matchers); err != nil {
				t.Fatal(err)
			}
			record := map[string]any{"id": c.name, "http": []any{map[string]any{"method": "GET", "path": []string{"{{BaseURL}}/"}, "matchers": matchers, "matchers-condition": c.condition}}}
			data, _ := json.Marshal([]any{record})
			hub, err := fingerprinthub.NewFingerPrintHubEngine(data, []byte("[]"))
			if err != nil {
				t.Fatal(err)
			}
			id := hub.HTTPTemplates()[0].ID
			if !hub.IsSimpleRootTemplate(id) {
				t.Fatal("not on batch path")
			}
			evidence := webevidence.Response{URL: "http://parity.invalid/", StatusCode: 200, Completeness: "full", Headers: c.headers, Body: []byte(c.body)}
			request, _ := http.NewRequest(http.MethodGet, evidence.URL, nil)
			response, err := (fingerprintReplay{evidence}).RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			content, err := httputil.DumpResponse(response, true)
			response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			matched, err := hub.MatchSimpleRootTemplates(content, c.icons, evidence.URL, evidence.URL, map[string]bool{id: true})
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := yaml.Marshal(record)
			ref := &templates.Template{}
			if err := yaml.Unmarshal(encoded, ref); err != nil {
				t.Fatal(err)
			}
			if err := ref.Compile(&protocols.ExecuterOptions{Options: &protocols.Options{Timeout: 1}}); err != nil {
				t.Fatal(err)
			}
			var hashes []string
			for _, icon := range c.icons {
				hashes = append(hashes, encode.Mmh3Hash32(icon), encode.Md5Hash(icon))
			}
			result, err := ref.ExecuteWithContextAndTransport(context.Background(), evidence.URL, nil, iconReplay{fingerprintReplay{evidence}, strings.Join(hashes, " ")})
			if err != nil {
				t.Fatal(err)
			}
			got, want := matched[id] != nil, result != nil && result.Matched
			t.Logf("batch=%v neutron=%v", got, want)
			if got != want {
				t.Fatal("batch/neutron semantic mismatch")
			}
		})
	}
}

func TestHubBatchHTTPTemplatesDigest(t *testing.T) {
	data, err := os.ReadFile("third_party/fingers/resources/fingerprinthub_web.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	hub, err := fingerprinthub.NewFingerPrintHubEngine(data, []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	records := hub.HTTPTemplates()
	encoded, _ := json.Marshal(records)
	if len(records) != 3139 || webevidence.SHA256(encoded) != "0c591b8068846a6e208b62df130bd530434f57f4a813d53aaeb5b0b38af72afa" {
		t.Fatalf("HTTPTemplates changed: count=%d SHA256=%s", len(records), webevidence.SHA256(encoded))
	}
}

func TestActiveTLSPinAndOriginKeepAlive(t *testing.T) {
	var hits, handshakes atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host != "vhost.invalid" {
			t.Errorf("Host=%q", r.Host)
		}
		fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		if hello.ServerName != "admitted.sni.invalid" {
			t.Errorf("SNI=%q", hello.ServerName)
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	input, _ := activeFixture(t, activeTarget)
	listenURL, _ := url.Parse(server.URL)
	input.Active.EntryURL = "https://target.invalid:" + listenURL.Port()
	input.Active.SNI = "admitted.sni.invalid"
	input.Active.Host = "vhost.invalid"
	target, _ := url.Parse(input.Active.EntryURL)
	transport, err := newActiveTransport(context.Background(), input, target)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	unit := &activeUnitTransport{activeTransport: transport}
	for i := 0; i < 3; i++ {
		request, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/%d", input.Active.EntryURL, i), nil)
		response, err := unit.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	for _, other := range []string{"https://other.invalid:" + listenURL.Port(), "https://target.invalid:1", "http://target.invalid:" + listenURL.Port(), "https://user@target.invalid:" + listenURL.Port()} {
		request, _ := http.NewRequest(http.MethodGet, other, nil)
		if _, err := unit.RoundTrip(request); err == nil {
			t.Errorf("accepted other origin %s", other)
		}
	}
	if hits.Load() != 3 || handshakes.Load() != 1 {
		t.Fatalf("hits=%d TLS handshakes=%d", hits.Load(), handshakes.Load())
	}
}
