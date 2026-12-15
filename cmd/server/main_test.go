package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSPACompressedAssetsAndRevalidation(t *testing.T) {
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	plain := []byte("console.log('workbench')")
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write(plain)
	_ = writer.Close()
	for name, body := range map[string][]byte{"index.html": []byte("<html></html>"), "assets/index-hash.js": plain, "assets/index-hash.js.gz": compressed.Bytes()} {
		if err := os.WriteFile(filepath.Join(directory, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	handler := spaHandler(directory)
	for _, test := range []struct {
		encoding string
		gzip     bool
	}{{"gzip, br", true}, {"gzip;q=0, *;q=1", false}, {"*;q=0.5", true}, {"", false}} {
		request := httptest.NewRequest("GET", "/assets/index-hash.js", nil)
		request.Header.Set("Accept-Encoding", test.encoding)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		body := response.Body.Bytes()
		if got := response.Header().Get("Content-Encoding") == "gzip"; got != test.gzip {
			t.Fatalf("encoding %q: gzip=%v", test.encoding, got)
		}
		if test.gzip {
			reader, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			body, err = io.ReadAll(reader)
			_ = reader.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(body, plain) || response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || response.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("wrong asset response: %v", response.Header())
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/", nil))
	if response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatal("entry HTML must revalidate after deployment")
	}
}

func TestSPAMissingAssetsReturn404InsteadOfHTMLFallback(t *testing.T) {
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	indexBody := []byte("<!doctype html><html><body>app</body></html>")
	if err := os.WriteFile(filepath.Join(directory, "index.html"), indexBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "assets", "existing-abc.js"), []byte("export const ok = 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	handler := spaHandler(directory)

	for _, missing := range []string{
		"/assets/nonexistent-chunk.js",
		"/assets/nonexistent-style.css",
		"/assets/",
		"/missing-script.js",
		"/styles.css",
		"/bundle.js.map",
		"/logo.png",
		"/hero.webp",
		"/icon.svg",
		"/font.woff2",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, missing, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: got status %d, want %d (body=%q)", missing, rec.Code, http.StatusNotFound, rec.Body.String())
		}
	}

	// Existing asset is served as 200.
	assetRec := httptest.NewRecorder()
	handler.ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, "/assets/existing-abc.js", nil))
	if assetRec.Code != http.StatusOK {
		t.Fatalf("GET /assets/existing-abc.js: got %d, want 200", assetRec.Code)
	}

	// Root and SPA history routes still fall back to index.html with Cache-Control: no-cache.
	for _, spaRoute := range []string{"/", "/intel/tasks/b477777d-d60b-42fc-acaf-1864c511ec8a", "/runs/example.com"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, spaRoute, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: got %d, want 200", spaRoute, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("GET %s: Cache-Control=%q, want no-cache", spaRoute, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), indexBody) {
			t.Errorf("GET %s: expected index.html fallback body, got %q", spaRoute, rec.Body.String())
		}
	}
}

func TestDownloadHandlerServesOnlyVisibleRegularFiles(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "agent.tar.gz"), []byte("package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, ".env"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := downloadHandler(directory)
	for _, test := range []struct {
		path string
		want int
	}{
		{"/downloads/agent.tar.gz", http.StatusOK},
		{"/downloads/.env", http.StatusNotFound},
		{"/downloads/", http.StatusNotFound},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.want {
			t.Errorf("GET %s: got %d, want %d", test.path, response.Code, test.want)
		}
	}
}
