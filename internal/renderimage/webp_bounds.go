package renderimage

import (
	"encoding/binary"
	"errors"
)

// DecodeConfig may stop at VP8X while the subsequent VP8/VP8L header declares
// a different, much larger frame. Bound every allocation-bearing header before
// decoding either pixels or alpha; screenshots are single-frame containers.
func validateWebPBounds(data []byte) error {
	bad := errors.New("invalid or oversized WebP frame/container")
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" || uint64(binary.LittleEndian.Uint32(data[4:8])) != uint64(len(data)-8) {
		return bad
	}
	canvasW, canvasH, frameW, frameH, frames := 0, 0, 0, 0, 0
	for offset := 12; offset < len(data); {
		if len(data)-offset < 8 {
			return bad
		}
		length := uint64(binary.LittleEndian.Uint32(data[offset+4 : offset+8]))
		padded := length + (length & 1)
		if padded > uint64(len(data)-offset-8) {
			return bad
		}
		chunk := data[offset+8 : offset+8+int(length)]
		switch string(data[offset : offset+4]) {
		case "VP8X":
			if len(chunk) != 10 || canvasW != 0 || chunk[0]&2 != 0 {
				return bad
			}
			canvasW = 1 + int(chunk[4]) + int(chunk[5])<<8 + int(chunk[6])<<16
			canvasH = 1 + int(chunk[7]) + int(chunk[8])<<8 + int(chunk[9])<<16
			if canvasW > 1920 || canvasH > 1080 {
				return bad
			}
		case "VP8 ":
			if len(chunk) < 10 {
				return bad
			}
			frames++
			frameW = int(binary.LittleEndian.Uint16(chunk[6:8]) & 0x3fff)
			frameH = int(binary.LittleEndian.Uint16(chunk[8:10]) & 0x3fff)
		case "VP8L":
			if len(chunk) < 5 || chunk[0] != 0x2f {
				return bad
			}
			frames++
			header := binary.LittleEndian.Uint32(chunk[1:5])
			frameW = 1 + int(header&0x3fff)
			frameH = 1 + int((header>>14)&0x3fff)
		case "ANIM", "ANMF":
			return bad
		}
		if frames > 1 || frames == 1 && (frameW < 1 || frameW > 1920 || frameH < 1 || frameH > 1080) {
			return bad
		}
		offset += 8 + int(padded)
	}
	if frames != 1 || canvasW != 0 && (canvasW != frameW || canvasH != frameH) {
		return bad
	}
	return nil
}
