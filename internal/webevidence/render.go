package webevidence

import (
	"bytes"
	"fmt"
	"image"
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
	if r.Completeness != "full" || r.StatusCode < 200 || r.StatusCode >= 600 || r.StatusCode >= 300 && r.StatusCode < 400 {
		return ""
	}
	if len(bytes.TrimSpace(r.Body)) == 0 && r.DecodedBytes == len(r.Body) && r.BodySHA256 == SHA256(r.Body) {
		return "empty-response"
	}
	if !BrowserApplicable(r) {
		return "non-html-content-type"
	}
	if DetectWAF(r) != nil {
		return ""
	}
	if (r.StatusCode == 403 || r.StatusCode == 404) && len(r.Body) <= 512 {
		text := strings.TrimSpace(string(r.Body))
		if text != "" && !strings.ContainsAny(text, "<>") {
			return "plain-error-page"
		}
	}
	return ""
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
