package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTruncateBytesUTF8Boundaries(t *testing.T) {
	if maxRawResponse != 512<<10 {
		t.Fatalf("maxRawResponse = %d, want %d", maxRawResponse, 512<<10)
	}
	if maxBodyExcerpt != 128<<10 {
		t.Fatalf("maxBodyExcerpt = %d, want %d", maxBodyExcerpt, 128<<10)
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
}
