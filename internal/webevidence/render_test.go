package webevidence

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"testing"
)

func TestRenderSkipConservative(t *testing.T) {
	for _, tc := range []struct {
		status                      int
		media, body, complete, want string
	}{
		{200, "application/json", `{"ok":true}`, "full", "non-html-content-type"},
		{200, "text/plain", "ok", "full", "non-html-content-type"},
		{404, "text/html", "not found", "full", "plain-error-page"},
		{403, "text/html", "<script>challenge()</script>", "full", ""},
		{200, "text/html", "", "full", "empty-response"},
		{200, "text/html", "", "partial", ""},
		{302, "text/plain", "", "full", ""},
		{200, "", "<h1>unknown MIME HTML</h1>", "full", ""},
	} {
		r := Response{StatusCode: tc.status, Headers: http.Header{"Content-Type": {tc.media}}, Body: []byte(tc.body), DecodedBytes: len(tc.body), Completeness: tc.complete}
		if got := RenderSkipReason(r); got != tc.want {
			t.Fatalf("%+v got=%s", tc, got)
		}
	}
}

func TestScreenshotDHashAndValidation(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 90, 80))
	for y := 0; y < 80; y++ {
		for x := 0; x < 90; x++ {
			v := uint8(255 - x*2)
			img.Set(x, y, color.RGBA{v, v, v, 255})
		}
	}
	if hash := ScreenshotDHash(img); hash != "ffffffffffffffff" {
		t.Fatal("dHash gradient orientation", hash)
	}
	var data bytes.Buffer
	if err := png.Encode(&data, img); err != nil {
		t.Fatal(err)
	}
	s := BrowserScreenshot{PNG: data.Bytes()}
	if _, err := DecodeScreenshot(&s); err != nil || s.DHash != "ffffffffffffffff" || s.MediaType != "image/png" {
		t.Fatal(err, s)
	}
	s.DHash = "0000000000000000"
	if _, err := DecodeScreenshot(&s); err == nil {
		t.Fatal("forged dHash accepted")
	}
	s.DHash = ""
	s.PNG = s.PNG[:len(s.PNG)-1]
	if _, err := DecodeScreenshot(&s); err == nil {
		t.Fatal("truncated PNG accepted")
	}
	s.PNG = data.Bytes()
	s.MediaType = "image/webp"
	if _, err := DecodeScreenshot(&s); err == nil {
		t.Fatal("PNG relabelled WebP accepted")
	}
}

func TestWebPContainerPixelsAndMetadata(t *testing.T) {
	// One lossy VP8 pixel, retained inline so the check needs no local tools.
	data, err := base64.StdEncoding.DecodeString("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	s := BrowserScreenshot{PNG: data, MediaType: "image/webp"}
	if _, err := DecodeScreenshot(&s); err != nil || s.Width != 1 || s.Height != 1 || len(s.DHash) != 16 {
		t.Fatal("valid WebP rejected", err, s)
	}
	s.PNG = append(append([]byte(nil), data...), 0)
	if _, err := DecodeScreenshot(&s); err == nil {
		t.Fatal("WebP trailing bytes accepted")
	}
	s.PNG = data[:len(data)-1]
	if _, err := DecodeScreenshot(&s); err == nil {
		t.Fatal("truncated WebP accepted")
	}
}
