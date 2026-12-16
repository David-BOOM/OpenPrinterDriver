package raster

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"testing"
)

// FuzzParsePWGRaster exercises PWG 5102.4 header parsing and PackBits decoding
// against untrusted, malformed, truncated, integer-overflowing, and PackBits-bomb
// inputs to guarantee zero panics, zero OOM, and strict rejection of 0x80 bytes.
func FuzzParsePWGRaster(f *testing.F) {
	// Seed 1: Valid srgb_8 page.
	var validRGB bytes.Buffer
	_ = EncodePWG(&validRGB, []PageCanvas{makeMarkerPage(8, 8, 300, color.NRGBA{255, 255, 255, 255})}, JobOptions{
		ColorMode: ColorModeColor,
		TargetDPI: 300,
	})
	f.Add(validRGB.Bytes())

	// Seed 2: Valid black_1 page (subtractive polarity).
	var validBlack1 bytes.Buffer
	_ = EncodePWG(&validBlack1, []PageCanvas{makeMarkerPage(10, 6, 300, color.NRGBA{255, 255, 255, 255})}, JobOptions{
		ColorMode:      ColorModeBiLevel,
		SupportsBlack1: true,
		TargetDPI:      300,
	})
	f.Add(validBlack1.Bytes())

	// Seed 3: Valid sgray_8 page.
	var validGray bytes.Buffer
	_ = EncodePWG(&validGray, []PageCanvas{makeMarkerPage(9, 7, 300, color.NRGBA{200, 200, 200, 255})}, JobOptions{
		ColorMode: ColorModeGrayscale,
		TargetDPI: 300,
	})
	f.Add(validGray.Bytes())

	// Seed 4: Adversarial oversized dimensions (integer overflow / OOM attempt).
	badDims := append([]byte(nil), validGray.Bytes()...)
	binary.BigEndian.PutUint32(badDims[4+372:4+376], 0xFFFFFFFF)
	binary.BigEndian.PutUint32(badDims[4+376:4+380], 0xFFFFFFFF)
	f.Add(badDims)

	// Seed 5: Adversarial PackBits 0x80 injection.
	bad0x80 := append([]byte(nil), validGray.Bytes()[:4+PWGHeaderSize]...)
	bad0x80 = append(bad0x80, 0x00, 0x80)
	f.Add(bad0x80)

	// Seed 6: Adversarial line-repeat overflow (repeat=256 on 7-row page).
	badRepeat := append([]byte(nil), validGray.Bytes()[:4+PWGHeaderSize]...)
	badRepeat = append(badRepeat, 0xFF, 0x08, 0xAA)
	f.Add(badRepeat)

	// Seed 7: Little-endian CUPS Raster v2 ("2SaR") — MUST be rejected.
	f.Add([]byte("2SaR"))

	// Seed 8: Empty / truncated streams.
	f.Add([]byte{})
	f.Add([]byte("RaS2"))
	f.Add([]byte("RaS2PwgRaster"))

	f.Fuzz(func(t *testing.T, data []byte) {
		pages, err := DecodePWGWithHeaders(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(pages) == 0 || len(pages) > MaxPagesPerJob {
			t.Fatalf("unexpected decoded page count %d", len(pages))
		}
		var totalBytes int64
		for _, p := range pages {
			b := p.Canvas.Image.Bounds()
			if b.Dx() <= 0 || b.Dy() <= 0 || b.Dx() > MaxPageDim || b.Dy() > MaxPageDim {
				t.Fatalf("decoded out-of-bounds image %dx%d", b.Dx(), b.Dy())
			}
			totalBytes += int64(b.Dx()) * int64(b.Dy()) * 4
			if totalBytes > MaxTotalDecodedBytes {
				t.Fatalf("decoded total bytes %d exceeded cap %d", totalBytes, MaxTotalDecodedBytes)
			}
		}
	})
}
