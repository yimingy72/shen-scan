package webevidence

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"strings"

	"golang.org/x/image/webp"
)

// RenderSource identifies the actual observation, not just its cluster. A reused
// result keeps the current lease identity and names its immutable source here.
type RenderSource struct {
	ID               string                `json:"id"`
	Identity         ExecutionIdentity     `json:"identity"`
	Parent           BrowserParentIdentity `json:"parent"`
	BodySHA256       string                `json:"body_sha256"`
	StructureSimHash string                `json:"structure_simhash"`
}

// RenderSkipReason only acts on a complete response. Unknown or truncated HTML
// must remain eligible; no negative JS/DOM evidence is invented by this filter.
func RenderSkipReason(r Response) string {
	if r.Completeness != "full" || r.StatusCode < 200 || r.StatusCode >= 600 || r.StatusCode >= 300 && r.StatusCode < 400 {
		return ""
	}
	if len(bytes.TrimSpace(r.Body)) == 0 && r.DecodedBytes == len(r.Body) {
		return "empty-response"
	}
	if !BrowserApplicable(r) {
		return "non-html-content-type"
	}
	if (r.StatusCode == 403 || r.StatusCode == 404) && len(r.Body) <= 512 {
		text := strings.TrimSpace(string(r.Body))
		if text != "" && !strings.ContainsAny(text, "<>") {
			return "plain-error-page"
		}
	}
	return ""
}

// DecodeScreenshot bounds allocations before decoding pixels and checks the
// full container, dimensions, digest and dHash. PNG remains a legacy wire field;
// an explicit media_type is required for WebP to avoid content-type confusion.
func DecodeScreenshot(s *BrowserScreenshot) (image.Image, error) {
	data := s.PNG
	if len(data) == 0 || len(data) > MaxScreenshot {
		return nil, fmt.Errorf("screenshot exceeds byte bound or is empty")
	}
	var config image.Config
	var decoded image.Image
	var err error
	switch s.MediaType {
	case "", "image/png":
		if !bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) || !bytes.HasSuffix(data, []byte{0, 0, 0, 0, 'I', 'E', 'N', 'D', 174, 66, 96, 130}) {
			return nil, fmt.Errorf("screenshot must be a complete PNG")
		}
		config, err = png.DecodeConfig(bytes.NewReader(data))
	case "image/webp":
		if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" || uint64(data[4])|uint64(data[5])<<8|uint64(data[6])<<16|uint64(data[7])<<24 != uint64(len(data)-8) {
			return nil, fmt.Errorf("screenshot must be a complete WebP")
		}
		config, err = webp.DecodeConfig(bytes.NewReader(data))
	default:
		return nil, fmt.Errorf("unsupported screenshot media type")
	}
	if err != nil || config.Width < 1 || config.Width > 1920 || config.Height < 1 || config.Height > 1080 {
		return nil, fmt.Errorf("invalid screenshot dimensions")
	}
	if s.Width != 0 && s.Width != config.Width || s.Height != 0 && s.Height != config.Height {
		return nil, fmt.Errorf("screenshot declared dimensions mismatch")
	}
	digest := SHA256(data)
	if s.SHA256 != "" && s.SHA256 != digest {
		return nil, fmt.Errorf("screenshot SHA256 mismatch")
	}
	if s.MediaType == "image/webp" {
		decoded, err = webp.Decode(bytes.NewReader(data))
	} else {
		decoded, err = png.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, fmt.Errorf("invalid screenshot pixels: %w", err)
	}
	hash := ScreenshotDHash(decoded)
	if s.DHash != "" && s.DHash != hash {
		return nil, fmt.Errorf("screenshot dHash mismatch")
	}
	s.Width, s.Height, s.SHA256, s.DHash = config.Width, config.Height, digest, hash
	if s.MediaType == "" {
		s.MediaType = "image/png"
	}
	return decoded, nil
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
