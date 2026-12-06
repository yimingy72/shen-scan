package renderimage

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestScreenshotDHashAndValidation(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 90, 80))
	for y := 0; y < 80; y++ {
		for x := 0; x < 90; x++ {
			v := uint8(255 - x*2)
			img.Set(x, y, color.RGBA{v, v, v, 255})
		}
	}
	if hash := webevidence.ScreenshotDHash(img); hash != "ffffffffffffffff" {
		t.Fatal("dHash gradient orientation", hash)
	}
	var data bytes.Buffer
	if err := png.Encode(&data, img); err != nil {
		t.Fatal(err)
	}
	s := webevidence.BrowserScreenshot{PNG: data.Bytes()}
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
	s := webevidence.BrowserScreenshot{PNG: data, MediaType: "image/webp"}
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

func TestVP8ColorRange(t *testing.T) {
	for _, tc := range []struct {
		y, cb, cr byte
		r, g, b   int
	}{{16, 128, 128, 0, 0, 0}, {235, 128, 128, 255, 255, 255}, {85, 111, 87, 15, 120, 45}} {
		yuv := image.NewYCbCr(image.Rect(0, 0, 1, 1), image.YCbCrSubsampleRatio444)
		yuv.Y[0], yuv.Cb[0], yuv.Cr[0] = tc.y, tc.cb, tc.cr
		r, g, b, _ := webpColorRange(yuv).At(0, 0).RGBA()
		for _, pair := range [][2]int{{int(r >> 8), tc.r}, {int(g >> 8), tc.g}, {int(b >> 8), tc.b}} {
			if d := pair[0] - pair[1]; d < -2 || d > 2 {
				t.Fatal("incorrect VP8 range", tc, r>>8, g>>8, b>>8)
			}
		}
	}
}

func TestWebPExtendedCanvasCannotHideLargeFrame(t *testing.T) {
	pixel, _ := base64.StdEncoding.DecodeString("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA")
	extended := append([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00"), make([]byte, 10)...)
	extended = append(extended, pixel[12:]...)
	binary.LittleEndian.PutUint32(extended[4:8], uint32(len(extended)-8))
	if err := validateWebPBounds(extended); err != nil {
		t.Fatal("valid one-pixel canvas rejected", err)
	}
	extended[24] = 1 // canvas 2x1, frame remains 1x1
	if err := validateWebPBounds(extended); err == nil {
		t.Fatal("mismatched frame/canvas accepted")
	}
	extended[24] = 0
	frameOffset := 30 + 8
	extended[frameOffset+6], extended[frameOffset+7] = 255, 63
	if err := validateWebPBounds(extended); err == nil {
		t.Fatal("large nested VP8 frame accepted")
	}
}
