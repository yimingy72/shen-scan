package renderimage

import (
	"image"
	"image/color"
)

// VP8 planes are BT.601 limited-range, whereas image.YCbCr.At uses JPEG's
// full-range conversion (golang/go#40173). Correct the range before hashing
// and thumbnail encoding; the original WebP bytes remain unchanged.
type vp8Image struct {
	yuv   *image.YCbCr
	alpha *image.NYCbCrA
}

func (v vp8Image) ColorModel() color.Model { return color.NRGBAModel }
func (v vp8Image) Bounds() image.Rectangle { return v.yuv.Bounds() }
func (v vp8Image) At(x, y int) color.Color {
	if !image.Pt(x, y).In(v.Bounds()) {
		return color.NRGBA{}
	}
	p := v.yuv.YCbCrAt(x, y)
	c, d, e := int(p.Y)-16, int(p.Cb)-128, int(p.Cr)-128
	clip := func(n int) uint8 { return uint8(max(0, min(255, n>>8))) }
	a := uint8(255)
	if v.alpha != nil {
		a = v.alpha.NYCbCrAAt(x, y).A
	}
	return color.NRGBA{R: clip(298*c + 409*e + 128), G: clip(298*c - 100*d - 208*e + 128), B: clip(298*c + 516*d + 128), A: a}
}

func webpColorRange(img image.Image) image.Image {
	switch v := img.(type) {
	case *image.YCbCr:
		return vp8Image{yuv: v}
	case *image.NYCbCrA:
		return vp8Image{yuv: &v.YCbCr, alpha: v}
	default:
		return img
	}
}
