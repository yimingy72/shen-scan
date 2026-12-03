package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTruncateBytesUTF8Boundaries(t *testing.T) {
	if maxRawResponse != 192<<10 {
		t.Fatalf("maxRawResponse = %d, want %d (legacy envelope)", maxRawResponse, 192<<10)
	}
	if maxBodyExcerpt != 32<<10 {
		t.Fatalf("maxBodyExcerpt = %d, want %d (legacy envelope)", maxBodyExcerpt, 32<<10)
	}
	if maxWebRawResponse != 512<<10 {
		t.Fatalf("maxWebRawResponse = %d, want %d", maxWebRawResponse, 512<<10)
	}
	if maxWebBodyExcerpt != 128<<10 {
		t.Fatalf("maxWebBodyExcerpt = %d, want %d", maxWebBodyExcerpt, 128<<10)
	}

	sample := []byte("HTTP/1.1 200 OK\r\n\r\n应付职工薪酬😀末尾测试")
	for limit := 0; limit <= len(sample)+3; limit++ {
		got, truncated := truncateBytes(sample, limit)
		wantTruncated := len(sample) > limit
		if truncated != wantTruncated {
			t.Fatalf("limit=%d truncated=%v want=%v", limit, truncated, wantTruncated)
		}
		if len(got) > limit {
			t.Fatalf("limit=%d result len=%d exceeds limit", limit, len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("limit=%d produced invalid UTF-8: %q", limit, got)
		}
		if strings.ContainsRune(got, utf8.RuneError) {
			t.Fatalf("limit=%d produced replacement char U+FFFD: %q", limit, got)
		}
		if !strings.HasPrefix(string(sample), got) {
			t.Fatalf("limit=%d result is not a prefix of input: %q", limit, got)
		}
	}

	// Exact reproduction of Chinese 3-byte character cut in the middle:
	// "应付职工薪酬" = 18 bytes (each char 3 bytes).
	cn := []byte("应付职工薪酬")
	for _, tc := range []struct {
		limit int
		want  string
		trunc bool
	}{
		{limit: 15, want: "应付职工薪", trunc: true},
		{limit: 16, want: "应付职工薪", trunc: true},
		{limit: 17, want: "应付职工薪", trunc: true},
		{limit: 18, want: "应付职工薪酬", trunc: false},
		{limit: 1, want: "", trunc: true},
		{limit: 2, want: "", trunc: true},
		{limit: 3, want: "应", trunc: true},
	} {
		got, trunc := truncateBytes(cn, tc.limit)
		if got != tc.want || trunc != tc.trunc {
			t.Fatalf("limit=%d got=(%q,%v) want=(%q,%v)", tc.limit, got, trunc, tc.want, tc.trunc)
		}
	}

	// Pure non-UTF-8 continuation bytes should not over-shrink past limit.
	bin := bytes.Repeat([]byte{0x80}, 32)
	kept, trunc := truncateUTF8Bytes(bin, 16)
	if !trunc || len(kept) != 16 {
		t.Fatalf("binary truncation got len=%d trunc=%v, want len=16 trunc=true", len(kept), trunc)
	}
}

func TestFetchHTTPOnce600KiBControlBytesStaysWithinBatchLimit(t *testing.T) {
	payload := append(bytes.Repeat([]byte{0x01}, 600<<10), []byte("应付职工薪酬")...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	a := newHTTPXTestAgent(t, "unused")
	obs := a.fetchHTTPOnce(context.Background(), Endpoint{URL: server.URL + "/"}, 5*time.Second)
	if obs.StatusCode != 200 || !obs.Truncated {
		t.Fatalf("unexpected status/truncated: status=%d truncated=%v err=%s", obs.StatusCode, obs.Truncated, obs.Error)
	}
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)+2 > maxBatchBytes-4096 {
		t.Fatalf("fetchHTTPOnce observation exceeded 2 MiB batch limit: %d > %d", len(raw)+2, maxBatchBytes-4096)
	}
	if !utf8.ValidString(obs.ResponseRaw) || !utf8.ValidString(obs.BodyExcerpt) || strings.ContainsRune(obs.ResponseRaw, utf8.RuneError) || strings.ContainsRune(obs.BodyExcerpt, utf8.RuneError) {
		t.Fatal("truncated observation contains invalid UTF-8 or U+FFFD")
	}
	if obs.RequestRaw == "" || obs.BodyExcerpt == "" {
		t.Fatalf("shrinking oversized ResponseRaw should preserve RequestRaw and BodyExcerpt: req=%d excerpt=%d", len(obs.RequestRaw), len(obs.BodyExcerpt))
	}
}

func TestFetchHTTPOnce400KiBChineseFullCapture(t *testing.T) {
	// ~400 KiB valid Chinese HTML (> legacy 192 KiB maxRawResponse and > 32 KiB maxBodyExcerpt).
	cnBody := "<html><title>财务报表</title>" + strings.Repeat("应付职工薪酬测试", 16500) + "</html>"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(cnBody))
	}))
	defer server.Close()

	a := newHTTPXTestAgent(t, "unused")
	obs := a.fetchHTTPOnce(context.Background(), Endpoint{URL: server.URL + "/"}, 5*time.Second)
	if obs.StatusCode != 200 || obs.Truncated {
		t.Fatalf("400 KiB Chinese response should not truncate under 512 KiB limit: status=%d truncated=%v err=%s", obs.StatusCode, obs.Truncated, obs.Error)
	}
	if len(obs.ResponseRaw) <= maxRawResponse || !strings.Contains(obs.ResponseRaw, cnBody) {
		t.Fatalf("ResponseRaw did not capture full 400 KiB Chinese page: len=%d", len(obs.ResponseRaw))
	}
	if len(obs.BodyExcerpt) <= maxBodyExcerpt || len(obs.BodyExcerpt) > maxWebBodyExcerpt {
		t.Fatalf("BodyExcerpt length out of expected 32KiB..128KiB range: len=%d", len(obs.BodyExcerpt))
	}
	if !utf8.ValidString(obs.ResponseRaw) || !utf8.ValidString(obs.BodyExcerpt) || strings.ContainsRune(obs.ResponseRaw, utf8.RuneError) || strings.ContainsRune(obs.BodyExcerpt, utf8.RuneError) {
		t.Fatal("Chinese capture produced invalid UTF-8 or U+FFFD")
	}
}

func TestHTTPXObservation600KiBControlBytesWithinBatchLimit(t *testing.T) {
	parsed, _ := url.Parse("http://60.205.145.231/")
	proxy := &httpxScopeProxy{
		inputs: map[string]httpxScopeTarget{
			httpxInputKey(parsed): {
				endpoint: Endpoint{URL: "http://60.205.145.231/", IP: "60.205.145.231"},
				url:      parsed,
				origin:   httpxOrigin(parsed),
			},
		},
	}
	body := strings.Repeat("\x01", 600<<10)
	obs, err := httpxObservation(httpxResult{
		Input:         "http://60.205.145.231/",
		URL:           "http://60.205.145.231/",
		StatusCode:    200,
		Request:       "GET / HTTP/1.1\r\nHost: 60.205.145.231\r\n\r\n",
		RawHeader:     "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n",
		Body:          body,
		ContentLength: len(body),
	}, proxy, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)+2 > maxBatchBytes-4096 {
		t.Fatalf("legacy httpxObservation exceeded 2 MiB batch limit: %d > %d", len(raw)+2, maxBatchBytes-4096)
	}
	if !obs.Truncated {
		t.Fatal("expected httpxObservation to mark Truncated=true on 600 KiB body")
	}
}
