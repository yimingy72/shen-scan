package webevidence

import (
	"bytes"
	"fmt"
	"image"
	"mime"
	"net/http"
	"strings"
)

// RenderSource identifies the actual observation, not just its cluster. A reused
// result keeps the current lease identity and names its immutable source here.
type RenderSource struct {
	Scope            string                `json:"scope,omitempty"`
	ID               string                `json:"id"`
	Identity         ExecutionIdentity     `json:"identity"`
	Parent           BrowserParentIdentity `json:"parent"`
	BodySHA256       string                `json:"body_sha256"`
	StructureSimHash string                `json:"structure_simhash"`
}

// RenderSkipReason only acts on a complete response. Unknown or truncated HTML
// must remain eligible; no negative JS/DOM evidence is invented by this filter.
func RenderSkipReason(r Response) string {
	// Even an empty or non-HTML response can navigate through HTTP Refresh.
	// Leave navigation and destination admission to the guarded browser path.
	for name, values := range r.Headers {
		if strings.EqualFold(name, "Refresh") {
			for _, value := range values {
				if strings.TrimSpace(value) != "" {
					return ""
				}
			}
		}
	}
	emptyProven := len(bytes.TrimSpace(r.Body)) == 0 && r.DecodedBytes == len(r.Body) && r.BodySHA256 == SHA256(r.Body)
	if r.Completeness == "full" && (r.StatusCode == http.StatusNoContent || r.StatusCode == http.StatusNotModified) && emptyProven {
		return "empty-response"
	}
	if r.Completeness != "full" || r.StatusCode < 200 || r.StatusCode >= 600 || r.StatusCode >= 300 && r.StatusCode < 400 {
		return ""
	}
	if emptyProven {
		return "empty-response"
	}
	if disposition := headerFolded(r.Headers, "Content-Disposition"); disposition != "" {
		if media, _, err := mime.ParseMediaType(disposition); err == nil && strings.EqualFold(media, "attachment") {
			return "non-html-content-type"
		}
	}
	if DetectWAF(r) != nil {
		if !BrowserApplicable(r) {
			return "non-html-content-type"
		}
		return ""
	}
	if !renderableMediaType(r) {
		return "non-html-content-type"
	}
	if BrowserApplicable(r) && (r.StatusCode == 403 || r.StatusCode == 404) && len(r.Body) <= 512 {
		text := strings.TrimSpace(string(r.Body))
		if text != "" && !strings.ContainsAny(text, "<>") {
			return "plain-error-page"
		}
	}
	return ""
}

func headerFolded(headers http.Header, target string) string {
	for name, values := range headers {
		if strings.EqualFold(name, target) {
			for _, v := range values {
				if strings.TrimSpace(v) != "" {
					return v
				}
			}
		}
	}
	return ""
}

func renderableMediaType(r Response) bool {
	if r.StatusCode <= 0 {
		return false
	}
	raw := headerFolded(r.Headers, "Content-Type")
	if raw == "" {
		return !looksBinaryBody(r)
	}
	media, _, err := mime.ParseMediaType(raw)
	if err != nil {
		media = raw
		if idx := strings.IndexByte(media, ';'); idx >= 0 {
			media = media[:idx]
		}
	}
	media = strings.ToLower(strings.TrimSpace(media))
	if media == "" {
		return !looksBinaryBody(r)
	}
	if strings.HasPrefix(media, "text/") {
		return true
	}
	if strings.HasSuffix(media, "+json") || strings.HasSuffix(media, "+xml") {
		return true
	}
	switch media {
	case "application/json", "application/xml", "application/xhtml+xml",
		"application/javascript", "application/x-javascript", "application/ecmascript":
		return true
	default:
		return false
	}
}

func looksBinaryBody(r Response) bool {
	if len(r.Body) == 0 || r.DecodedBytes != len(r.Body) || r.BodySHA256 != SHA256(r.Body) {
		return false
	}
	if bytes.IndexByte(r.Body, 0) >= 0 {
		return true
	}
	for _, sig := range [][]byte{
		[]byte("%PDF-"),
		[]byte("\x89PNG\r\n\x1a\n"),
		[]byte("\xff\xd8\xff"),
		[]byte("GIF87a"),
		[]byte("GIF89a"),
		[]byte("PK\x03\x04"),
		[]byte("\x1f\x8b\x08"),
	} {
		if bytes.HasPrefix(r.Body, sig) {
			return true
		}
	}
	return false
}

// ScreenshotDHash compares the average luminance of adjacent 9x8 cells. Area
// averaging avoids missing thin page features that point sampling would alias.
func ScreenshotDHash(img image.Image) string {
	b := img.Bounds()
	var cells [8][9]uint64
	for y := 0; y < 8; y++ {
		for x := 0; x < 9; x++ {
			var sum, count uint64
			for yy := b.Min.Y + y*b.Dy()/8; yy < b.Min.Y+max(y*b.Dy()/8+1, (y+1)*b.Dy()/8) && yy < b.Max.Y; yy++ {
				for xx := b.Min.X + x*b.Dx()/9; xx < b.Min.X+max(x*b.Dx()/9+1, (x+1)*b.Dx()/9) && xx < b.Max.X; xx++ {
					r, g, bl, _ := img.At(xx, yy).RGBA()
					sum += uint64(299*r + 587*g + 114*bl)
					count++
				}
			}
			cells[y][x] = sum / max(1, count)
		}
	}
	var hash uint64
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			hash <<= 1
			if cells[y][x] > cells[y][x+1] {
				hash |= 1
			}
		}
	}
	return fmt.Sprintf("%016x", hash)
}
