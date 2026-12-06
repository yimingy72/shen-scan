package renderimage

import (
	"bytes"
	"fmt"
	"image"
	"image/png"

	"golang.org/x/image/webp"
	"scanplatform/internal/webevidence"
)

// DecodeScreenshot bounds allocations before decoding pixels and checks the
// full container, dimensions, digest and dHash. PNG remains a legacy wire field;
// an explicit media_type is required for WebP to avoid content-type confusion.
func DecodeScreenshot(s *webevidence.BrowserScreenshot) (image.Image, error) {
	data := s.PNG
	if len(data) == 0 || len(data) > webevidence.MaxScreenshot {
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
		if err := validateWebPBounds(data); err != nil {
			return nil, err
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
	digest := webevidence.SHA256(data)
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
	if s.MediaType == "image/webp" {
		decoded = webpColorRange(decoded)
	}
	hash := webevidence.ScreenshotDHash(decoded)
	if s.DHash != "" && s.DHash != hash {
		return nil, fmt.Errorf("screenshot dHash mismatch")
	}
	s.Width, s.Height, s.SHA256, s.DHash = config.Width, config.Height, digest, hash
	if s.MediaType == "" {
		s.MediaType = "image/png"
	}
	return decoded, nil
}
