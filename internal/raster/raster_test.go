package raster

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Helper: build a synthetic canvas with unique corner/quadrant markers so pixel
// flips, rotations, scaling, and reading orders are 100% unambiguous.
func makeMarkerPage(w, h, dpi int, bg color.NRGBA) PageCanvas {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	fillRect(img, img.Bounds(), bg)
	// Distinct colored corner blocks (4x4) for orientation verification:
	// Top-Left = Red, Top-Right = Green, Bottom-Left = Blue, Bottom-Right = Yellow.
	s := min(4, min(w/2, h/2))
	if s < 1 {
		s = 1
	}
	fillRect(img, image.Rect(0, 0, s, s), color.NRGBA{255, 0, 0, 255})
	fillRect(img, image.Rect(w-s, 0, w, s), color.NRGBA{0, 255, 0, 255})
	fillRect(img, image.Rect(0, h-s, s, h), color.NRGBA{0, 0, 255, 255})
	fillRect(img, image.Rect(w-s, h-s, w, h), color.NRGBA{255, 255, 0, 255})
	return PageCanvas{Image: img, DPI: dpi}
}

func makeSolidPage(w, h, dpi int, c color.NRGBA) PageCanvas {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	fillRect(img, img.Bounds(), c)
	return PageCanvas{Image: img, DPI: dpi}
}

// ============================================================================
// 1. PWG 5102.4 Wire Conformance, Exact 1796B Offsets, F2 black_1 Polarity, F5
// ============================================================================

func TestPWGHeaderExactByteOffsets(t *testing.T) {
	page := makeMarkerPage(25, 19, 300, color.NRGBA{255, 255, 255, 255})
	page.MediaName = "A4"
	page.CrossFeedTransform = -1
	page.FeedTransform = -1

	var buf bytes.Buffer
	opts := JobOptions{
		ColorMode:      ColorModeColor,
		Duplex:         DuplexShortEdge,
		TargetDPI:      300,
		MediaName:      "A4",
		Quality:        5,
		Copies:         4, // F5 invariant: header NumCopies MUST still be 1!
		OutputFormat:   FormatPWGRaster,
		SupportsBlack1: true,
	}
	if err := EncodePWG(&buf, []PageCanvas{page}, opts); err != nil {
		t.Fatalf("EncodePWG failed: %v", err)
	}

	raw := buf.Bytes()
	if len(raw) < 4+PWGHeaderSize {
		t.Fatalf("stream too short: %d bytes", len(raw))
	}
	if got := string(raw[0:4]); got != "RaS2" {
		t.Fatalf("sync word = %q, want RaS2", got)
	}

	hdr := raw[4 : 4+PWGHeaderSize]
	be := binary.BigEndian

	if got := readCString(hdr[0:64]); got != "PwgRaster" {
		t.Errorf("@0 PwgRaster = %q, want PwgRaster", got)
	}
	if got := be.Uint32(hdr[272:276]); got != 1 {
		t.Errorf("@272 Duplex = %d, want 1", got)
	}
	if gotX, gotY := be.Uint32(hdr[276:280]), be.Uint32(hdr[280:284]); gotX != 300 || gotY != 300 {
		t.Errorf("@276 HWResolution = [%d,%d], want [300,300]", gotX, gotY)
	}
	if got := be.Uint32(hdr[340:344]); got != 1 {
		t.Errorf("@340 NumCopies = %d, want 1 (F5 invariant)", got)
	}
	if got := be.Uint32(hdr[368:372]); got != 1 {
		t.Errorf("@368 Tumble = %d, want 1", got)
	}
	if got := be.Uint32(hdr[372:376]); got != 25 {
		t.Errorf("@372 Width = %d, want 25", got)
	}
	if got := be.Uint32(hdr[376:380]); got != 19 {
		t.Errorf("@376 Height = %d, want 19", got)
	}
	if got := be.Uint32(hdr[384:388]); got != 8 {
		t.Errorf("@384 BitsPerColor = %d, want 8", got)
	}
	if got := be.Uint32(hdr[388:392]); got != 24 {
		t.Errorf("@388 BitsPerPixel = %d, want 24", got)
	}
	if got := be.Uint32(hdr[392:396]); got != 75 {
		t.Errorf("@392 BytesPerLine = %d, want 75", got)
	}
	if got := be.Uint32(hdr[396:400]); got != 0 {
		t.Errorf("@396 ColorOrder = %d, want 0", got)
	}
	if got := be.Uint32(hdr[400:404]); got != PWGColorSpaceSRGB {
		t.Errorf("@400 ColorSpace = %d, want %d (sRGB)", got, PWGColorSpaceSRGB)
	}
	if got := be.Uint32(hdr[420:424]); got != 3 {
		t.Errorf("@420 NumColors = %d, want 3", got)
	}
	if got := be.Uint32(hdr[452:456]); got != 1 {
		t.Errorf("@452 TotalPageCount = %d, want 1", got)
	}
	if got := int32(be.Uint32(hdr[456:460])); got != -1 {
		t.Errorf("@456 CrossFeedTransform = %d, want -1", got)
	}
	if got := int32(be.Uint32(hdr[460:464])); got != -1 {
		t.Errorf("@460 FeedTransform = %d, want -1", got)
	}
	if got := be.Uint32(hdr[484:488]); got != 5 {
		t.Errorf("@484 PrintQuality = %d, want 5", got)
	}
	if got := readCString(hdr[1732:1796]); got != "iso_a4_210x297mm" {
		t.Errorf("@1732 PageSizeName = %q, want iso_a4_210x297mm", got)
	}

	// Verify round-trip pixel equality.
	decoded, err := DecodePWGWithHeaders(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("DecodePWGWithHeaders failed: %v", err)
	}
	if len(decoded) != 1 {
		t.Fatalf("decoded %d pages, want 1", len(decoded))
	}
	if !bytes.Equal(decoded[0].Canvas.Image.Pix, page.Image.Pix) {
		t.Fatalf("PWG srgb_8 round-trip pixel mismatch")
	}
}

func TestPWGBlack1SubtractivePolarityAndSGray8Fallback(t *testing.T) {
	// Create 10x2 synthetic pattern:
	// Row 0: B W B W W W W B | B W  (bits: 10100001 = 0xA1, 10000000 = 0x80; trailing 6 pad bits MUST be 0!)
	// Row 1: All white (must pack to 0x00, 0x00 — NEVER 0xFF!)
	img := newWhiteNRGBA(10, 2)
	black := color.NRGBA{0, 0, 0, 255}
	for _, x := range []int{0, 2, 7, 8} {
		img.SetNRGBA(x, 0, black)
	}
	page := PageCanvas{Image: img, DPI: 300}

	// Case A: SupportsBlack1 == true -> ColorSpace=3 (Black), 1bpp, subtractive (1=black, 0=white).
	var pwgBlack1 bytes.Buffer
	err := EncodePWG(&pwgBlack1, []PageCanvas{page}, JobOptions{
		ColorMode:      ColorModeBiLevel,
		DitherMode:     DitherThreshold,
		SupportsBlack1: true,
		TargetDPI:      300,
	})
	if err != nil {
		t.Fatalf("EncodePWG black_1 failed: %v", err)
	}

	raw := pwgBlack1.Bytes()
	pages, err := DecodePWGWithHeaders(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("DecodePWGWithHeaders black_1 failed: %v", err)
	}
	h := pages[0].Header
	if h.ColorSpace != PWGColorSpaceBlack || h.BitsPerColor != 1 || h.BitsPerPixel != 1 || h.NumColors != 1 || h.BytesPerLine != 2 {
		t.Fatalf("unexpected black_1 header: CS=%d BPC=%d BPP=%d NumColors=%d BPL=%d",
			h.ColorSpace, h.BitsPerColor, h.BitsPerPixel, h.NumColors, h.BytesPerLine)
	}

	// Directly unpack the compressed raster bytes to assert exact subtractive bits!
	var unpackedRows [][]byte
	br := bufio.NewReader(bytes.NewReader(raw[4+PWGHeaderSize:]))
	err = DecodePackBitsPage(br, 2, 2, 1, PackBitsPWG, func(y, repeat int, row []byte) {
		for k := 0; k < repeat; k++ {
			cp := append([]byte(nil), row...)
			unpackedRows = append(unpackedRows, cp)
		}
	})
	if err != nil {
		t.Fatalf("DecodePackBitsPage failed: %v", err)
	}
	if len(unpackedRows) != 2 {
		t.Fatalf("got %d rows, want 2", len(unpackedRows))
	}
	if unpackedRows[0][0] != 0xA1 || unpackedRows[0][1] != 0x80 {
		t.Fatalf("F2 polarity violation on row 0: got [%02X %02X], want [A1 80]", unpackedRows[0][0], unpackedRows[0][1])
	}
	if unpackedRows[1][0] != 0x00 || unpackedRows[1][1] != 0x00 {
		t.Fatalf("F2 polarity violation on all-white row 1: got [%02X %02X], want [00 00]", unpackedRows[1][0], unpackedRows[1][1])
	}

	// Verify decoded NRGBA pixels match original black/white pixels exactly.
	if !bytes.Equal(pages[0].Canvas.Image.Pix, img.Pix) {
		t.Fatalf("black_1 round-trip pixel mismatch")
	}

	// Case B: SupportsBlack1 == false -> MUST fall back to sgray_8 (CS=18, additive 0x00/0xFF).
	var pwgFallback bytes.Buffer
	err = EncodePWG(&pwgFallback, []PageCanvas{page}, JobOptions{
		ColorMode:      ColorModeBiLevel,
		DitherMode:     DitherThreshold,
		SupportsBlack1: false,
		TargetDPI:      300,
	})
	if err != nil {
		t.Fatalf("EncodePWG sgray_8 fallback failed: %v", err)
	}
	fbPages, err := DecodePWGWithHeaders(bytes.NewReader(pwgFallback.Bytes()))
	if err != nil {
		t.Fatalf("DecodePWGWithHeaders fallback failed: %v", err)
	}
	fh := fbPages[0].Header
	if fh.ColorSpace != PWGColorSpaceSGray || fh.BitsPerColor != 8 || fh.BitsPerPixel != 8 || fh.BytesPerLine != 10 {
		t.Fatalf("unexpected fallback header: CS=%d BPC=%d BPP=%d BPL=%d",
			fh.ColorSpace, fh.BitsPerColor, fh.BitsPerPixel, fh.BytesPerLine)
	}
	if !bytes.Equal(fbPages[0].Canvas.Image.Pix, img.Pix) {
		t.Fatalf("sgray_8 fallback round-trip pixel mismatch")
	}
}

// ============================================================================
// 2. PackBits Two-Level Codec: PWG (No 0x80) vs URF (0x80 White Fill)
// ============================================================================

func TestPackBitsPWGForbids0x80AndRoundTrips(t *testing.T) {
	// Test lengths including 1, 2, 127, 128, 129, 130, 260 distinct units across 1B and 3B units.
	for _, unitBytes := range []int{1, 3} {
		for _, numUnits := range []int{1, 2, 3, 127, 128, 129, 130, 257, 300} {
			line := make([]byte, numUnits*unitBytes)
			for u := 0; u < numUnits; u++ {
				for b := 0; b < unitBytes; b++ {
					line[u*unitBytes+b] = byte((u*37 + b*13) & 0xFF)
				}
			}

			enc, err := EncodePackBitsLine(nil, line, unitBytes, PackBitsPWG)
			if err != nil {
				t.Fatalf("EncodePackBitsLine(unit=%d, n=%d): %v", unitBytes, numUnits, err)
			}

			// Walk encoded packets and verify NO control byte is 0x80!
			for pos := 0; pos < len(enc); {
				ctrl := enc[pos]
				pos++
				if ctrl == 0x80 {
					t.Fatalf("PWG PackBits emitted forbidden control byte 0x80 (unit=%d, n=%d)", unitBytes, numUnits)
				}
				if ctrl <= 0x7F {
					pos += unitBytes
				} else {
					pos += (257 - int(ctrl)) * unitBytes
				}
			}

			// Round-trip decode via DecodePackBitsPage (1 line, repeat byte 0x00).
			var stream bytes.Buffer
			stream.WriteByte(0x00)
			stream.Write(enc)
			var got []byte
			err = DecodePackBitsPage(bufio.NewReader(&stream), 1, len(line), unitBytes, PackBitsPWG, func(y, rep int, row []byte) {
				got = append([]byte(nil), row...)
			})
			if err != nil {
				t.Fatalf("DecodePackBitsPage(unit=%d, n=%d): %v", unitBytes, numUnits, err)
			}
			if !bytes.Equal(got, line) {
				t.Fatalf("PackBits round-trip mismatch (unit=%d, n=%d)", unitBytes, numUnits)
			}
		}
	}

	// Verify PWG decoder explicitly rejects 0x80 control byte.
	badStream := []byte{0x00, 0x80} // 1 line, 0x80 control byte
	err := DecodePackBitsPage(bufio.NewReader(bytes.NewReader(badStream)), 1, 8, 1, PackBitsPWG, nil)
	if !errors.Is(err, ErrInvalidPackBits) {
		t.Fatalf("PWG DecodePackBitsPage(0x80) err = %v, want ErrInvalidPackBits", err)
	}

	// Verify URF decoder accepts 0x80 and fills rest of scanline with 0xFF (white).
	urfStream := []byte{0x00, 0x01, 0x11, 0x80} // 2 bytes of 0x11, then 0x80 fills remaining 6 bytes with 0xFF
	var gotURF []byte
	err = DecodePackBitsPage(bufio.NewReader(bytes.NewReader(urfStream)), 1, 8, 1, PackBitsURF, func(y, rep int, row []byte) {
		gotURF = append([]byte(nil), row...)
	})
	if err != nil {
		t.Fatalf("URF DecodePackBitsPage(0x80) unexpected error: %v", err)
	}
	wantURF := []byte{0x11, 0x11, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if !bytes.Equal(gotURF, wantURF) {
		t.Fatalf("URF 0x80 decode = %X, want %X", gotURF, wantURF)
	}
}

// ============================================================================
// 3. Apple URF, Mopria PCLm, and Legacy PCL 5e Wire Conformance
// ============================================================================

func TestURFEncodeDecodeAnd0x80TrailingWhite(t *testing.T) {
	// Page 1: RGB with trailing white rows & right-side white space (exercises URF 0x80).
	p1 := makeMarkerPage(32, 24, 300, color.NRGBA{255, 255, 255, 255})
	p2 := makeSolidPage(32, 24, 300, color.NRGBA{255, 255, 255, 255})

	var buf bytes.Buffer
	opts := JobOptions{
		ColorMode: ColorModeColor,
		Duplex:    DuplexLongEdge,
		Quality:   5,
		TargetDPI: 300,
	}
	if err := EncodeURF(&buf, []PageCanvas{p1, p2}, opts); err != nil {
		t.Fatalf("EncodeURF failed: %v", err)
	}
	raw := buf.Bytes()
	if string(raw[0:8]) != "UNIRAST\x00" {
		t.Fatalf("URF magic = %q, want UNIRAST\\x00", string(raw[0:8]))
	}
	if gotCount := binary.BigEndian.Uint32(raw[8:12]); gotCount != 2 {
		t.Fatalf("URF page count = %d, want 2", gotCount)
	}
	// Verify all-white page 2 uses 0x80 white-fill packet in the wire stream.
	if !bytes.Contains(raw[12+32:], []byte{0x80}) {
		t.Errorf("expected URF encoder to use 0x80 trailing-white compression")
	}

	decoded, err := DecodeURFWithHeaders(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("DecodeURFWithHeaders failed: %v", err)
	}
	if len(decoded) != 2 {
		t.Fatalf("decoded %d pages, want 2", len(decoded))
	}
	if decoded[0].Header.BitsPerPixel != 24 || decoded[0].Header.ColorSpace != URFColorSpaceSRGB ||
		decoded[0].Header.Duplex != URFDuplexLongEdge || decoded[0].Header.Quality != 5 || decoded[0].Header.DPI != 300 {
		t.Fatalf("unexpected URF header: %+v", decoded[0].Header)
	}
	if !bytes.Equal(decoded[0].Canvas.Image.Pix, p1.Image.Pix) {
		t.Fatalf("URF page 1 round-trip pixel mismatch")
	}
	if !bytes.Equal(decoded[1].Canvas.Image.Pix, p2.Image.Pix) {
		t.Fatalf("URF page 2 round-trip pixel mismatch")
	}

	// Grayscale URF round-trip.
	var grayBuf bytes.Buffer
	if err := EncodeURF(&grayBuf, []PageCanvas{p1}, JobOptions{ColorMode: ColorModeGrayscale, TargetDPI: 300}); err != nil {
		t.Fatalf("EncodeURF gray failed: %v", err)
	}
	grayDec, err := DecodeURFWithHeaders(bytes.NewReader(grayBuf.Bytes()))
	if err != nil {
		t.Fatalf("DecodeURFWithHeaders gray failed: %v", err)
	}
	if grayDec[0].Header.BitsPerPixel != 8 || grayDec[0].Header.ColorSpace != URFColorSpaceSGray {
		t.Fatalf("unexpected gray URF header: %+v", grayDec[0].Header)
	}
}

func TestPCLmValidPDFHeaderStripsFlateAndDCT(t *testing.T) {
	// 40px tall with stripHeight=16 -> 3 strips (16, 16, 8).
	page := makeMarkerPage(24, 40, 300, color.NRGBA{240, 245, 250, 255})

	// Test 1: Grayscale FlateDecode lossless pixel extraction + xref validation.
	var flateBuf bytes.Buffer
	if err := EncodePCLm(&flateBuf, []PageCanvas{page}, JobOptions{
		ColorMode:       ColorModeGrayscale,
		TargetDPI:       300,
		PCLmStripHeight: 16,
	}); err != nil {
		t.Fatalf("EncodePCLm flate failed: %v", err)
	}
	pdf := flateBuf.Bytes()
	verifyPCLmStructure(t, pdf, "/DeviceGray", "/FlateDecode", []int{16, 16, 8})

	// Decompress FlateDecode strips and verify exact BT.709 grayscale pixel match!
	wantGray := ToGrayscale(page.Image)
	strips := extractPDFImageStreams(t, pdf)
	if len(strips) != 3 {
		t.Fatalf("got %d strips, want 3", len(strips))
	}
	var reconstructed []byte
	for _, st := range strips {
		zr, err := zlib.NewReader(bytes.NewReader(st))
		if err != nil {
			t.Fatalf("zlib.NewReader strip failed: %v", err)
		}
		raw, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			t.Fatalf("zlib read strip failed: %v", err)
		}
		reconstructed = append(reconstructed, raw...)
	}
	if !bytes.Equal(reconstructed, wantGray.Pix) {
		t.Fatalf("PCLm FlateDecode reconstructed grayscale pixels do not match")
	}

	// Test 2: Color DCTDecode (JPEG) strips.
	var dctBuf bytes.Buffer
	if err := EncodePCLm(&dctBuf, []PageCanvas{page}, JobOptions{
		ColorMode:       ColorModeColor,
		TargetDPI:       300,
		PCLmStripHeight: 16,
		PCLmUseJPEG:     true,
	}); err != nil {
		t.Fatalf("EncodePCLm DCTDecode failed: %v", err)
	}
	dctPDF := dctBuf.Bytes()
	verifyPCLmStructure(t, dctPDF, "/DeviceRGB", "/DCTDecode", []int{16, 16, 8})
	dctStrips := extractPDFImageStreams(t, dctPDF)
	expectedHeights := []int{16, 16, 8}
	for i, st := range dctStrips {
		img, err := jpeg.Decode(bytes.NewReader(st))
		if err != nil {
			t.Fatalf("jpeg.Decode PCLm strip %d failed: %v", i, err)
		}
		if img.Bounds().Dx() != 24 || img.Bounds().Dy() != expectedHeights[i] {
			t.Fatalf("strip %d JPEG dims = %dx%d, want 24x%d", i, img.Bounds().Dx(), img.Bounds().Dy(), expectedHeights[i])
		}
	}
}

func verifyPCLmStructure(t *testing.T, pdf []byte, wantCS, wantFilter string, wantStripHeights []int) {
	t.Helper()
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7\n%PCLm 1.0\n")) {
		t.Fatalf("PCLm missing required PDF-1.7 / PCLm 1.0 header")
	}
	if !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatalf("PCLm missing %%%%EOF trailer")
	}
	// Verify startxref points directly to "xref\n" and every object offset points to "<id> 0 obj\n".
	idx := bytes.LastIndex(pdf, []byte("startxref\n"))
	if idx < 0 {
		t.Fatalf("missing startxref")
	}
	rest := string(pdf[idx+len("startxref\n"):])
	lineEnd := strings.IndexByte(rest, '\n')
	xrefOff, err := strconv.Atoi(strings.TrimSpace(rest[:lineEnd]))
	if err != nil {
		t.Fatalf("bad startxref offset: %v", err)
	}
	if !bytes.HasPrefix(pdf[xrefOff:], []byte("xref\n")) {
		t.Fatalf("startxref offset %d does not point to xref", xrefOff)
	}
	xrefLines := strings.Split(string(pdf[xrefOff:idx]), "\n")
	if len(xrefLines) < 4 {
		t.Fatalf("xref too short")
	}
	for objID := 1; objID < len(xrefLines)-2; objID++ {
		line := xrefLines[objID+2] // skip "xref", "0 N", and free entry 0
		if strings.HasPrefix(line, "trailer") {
			break
		}
		off, err := strconv.Atoi(strings.Fields(line)[0])
		if err != nil {
			t.Fatalf("xref line %q invalid: %v", line, err)
		}
		wantPrefix := fmt.Sprintf("%d 0 obj\n", objID)
		if !bytes.HasPrefix(pdf[off:], []byte(wantPrefix)) {
			t.Errorf("xref obj %d offset %d does not start with %q (got %q)", objID, off, wantPrefix, string(pdf[off:min(len(pdf), off+16)]))
		}
	}

	re := regexp.MustCompile(`/Subtype /Image /Width \d+ /Height (\d+) /ColorSpace (/\w+) /BitsPerComponent 8 /Filter (/\w+)`)
	matches := re.FindAllSubmatch(pdf, -1)
	if len(matches) != len(wantStripHeights) {
		t.Fatalf("found %d image XObjects, want %d", len(matches), len(wantStripHeights))
	}
	for i, m := range matches {
		h, _ := strconv.Atoi(string(m[1]))
		if h != wantStripHeights[i] {
			t.Errorf("strip %d height = %d, want %d", i, h, wantStripHeights[i])
		}
		if string(m[2]) != wantCS {
			t.Errorf("strip %d ColorSpace = %s, want %s", i, m[2], wantCS)
		}
		if string(m[3]) != wantFilter {
			t.Errorf("strip %d Filter = %s, want %s", i, m[3], wantFilter)
		}
	}
}

func extractPDFImageStreams(t *testing.T, pdf []byte) [][]byte {
	t.Helper()
	re := regexp.MustCompile(`/Subtype /Image [^\n]+ /Length (\d+) >>\nstream\n`)
	locs := re.FindAllSubmatchIndex(pdf, -1)
	var out [][]byte
	for _, loc := range locs {
		length, err := strconv.Atoi(string(pdf[loc[2]:loc[3]]))
		if err != nil {
			t.Fatalf("parse stream length: %v", err)
		}
		start := loc[1]
		out = append(out, pdf[start:start+length])
	}
	return out
}

func TestPCL5ePJLFramingAndMode2TIFFPackBitsRoundTrip(t *testing.T) {
	// 16x4 deterministic black/white pattern.
	img := newWhiteNRGBA(16, 4)
	black := color.NRGBA{0, 0, 0, 255}
	for x := 0; x < 16; x += 2 {
		img.SetNRGBA(x, 0, black) // 10101010 = 0xAA, 0xAA
	}
	for x := 0; x < 16; x++ {
		img.SetNRGBA(x, 1, black) // 0xFF, 0xFF
	}
	// Row 2: all white (0x00, 0x00)
	img.SetNRGBA(15, 3, black) // 0x00, 0x01

	var buf bytes.Buffer
	err := EncodePCL5e(&buf, []PageCanvas{{Image: img, DPI: 300, MediaName: "A4"}}, JobOptions{
		DitherMode: DitherThreshold,
		Duplex:     DuplexLongEdge,
		TargetDPI:  300,
		MediaName:  "A4",
	})
	if err != nil {
		t.Fatalf("EncodePCL5e failed: %v", err)
	}
	raw := buf.Bytes()
	s := string(raw)

	for _, want := range []string{
		PJLUniversalExit + `@PJL JOB NAME="OpenPrinterDriver"`,
		"@PJL SET RESOLUTION=300",
		"@PJL SET DUPLEX=ON",
		"@PJL SET BINDING=LONGEDGE",
		"@PJL ENTER LANGUAGE=PCL",
		"\x1b&l26A", // A4
		"\x1b&l1S",  // Long-edge duplex
		"\x1b*t300R",
		PCLStartRaster,
		PCLMode2TIFF,
		PCLEndRaster + PCLFormFeed,
		"@PJL EOJ",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("PCL 5e stream missing expected sequence %q", want)
		}
	}

	// Parse and decode every \x1b*b<n>W row payload via DecodeTIFFPackBits.
	idx := bytes.Index(raw, []byte(PCLMode2TIFF))
	if idx < 0 {
		t.Fatalf("missing Mode 2 sequence")
	}
	cur := raw[idx+len(PCLMode2TIFF):]
	var decodedRows [][]byte
	for len(decodedRows) < 4 {
		if !bytes.HasPrefix(cur, []byte("\x1b*b")) {
			t.Fatalf("expected \\x1b*b row prefix, got %q", cur[:min(10, len(cur))])
		}
		cur = cur[3:]
		wPos := bytes.IndexByte(cur, 'W')
		if wPos < 0 {
			t.Fatalf("missing W terminator")
		}
		n, err := strconv.Atoi(string(cur[:wPos]))
		if err != nil {
			t.Fatalf("bad row length: %v", err)
		}
		cur = cur[wPos+1:]
		row, err := DecodeTIFFPackBits(cur[:n], 2)
		if err != nil {
			t.Fatalf("DecodeTIFFPackBits row %d failed: %v", len(decodedRows), err)
		}
		decodedRows = append(decodedRows, row)
		cur = cur[n:]
	}

	wantRows := [][]byte{{0xAA, 0xAA}, {0xFF, 0xFF}, {0x00, 0x00}, {0x00, 0x01}}
	for i, w := range wantRows {
		if !bytes.Equal(decodedRows[i], w) {
			t.Errorf("PCL5e row %d = %X, want %X", i, decodedRows[i], w)
		}
	}
}

// ============================================================================
// 4. Color Pipeline: BT.709 Grayscale (Alpha over White) & 3 Dither Modes
// ============================================================================

func TestColorToGrayscaleAndBiLevelModes(t *testing.T) {
	// Test alpha compositing over white + exact BT.709 coefficients.
	img := image.NewNRGBA(image.Rect(0, 0, 5, 1))
	img.SetNRGBA(0, 0, color.NRGBA{255, 0, 0, 255})   // Pure Red -> round(0.2126*255) = 54
	img.SetNRGBA(1, 0, color.NRGBA{0, 255, 0, 255})   // Pure Green -> round(0.7152*255) = 182
	img.SetNRGBA(2, 0, color.NRGBA{0, 0, 255, 255})   // Pure Blue -> round(0.0722*255) = 18
	img.SetNRGBA(3, 0, color.NRGBA{0, 0, 0, 0})       // Transparent black over white -> 255
	img.SetNRGBA(4, 0, color.NRGBA{0, 0, 0, 128})     // ~50% black over white -> ~127

	gray := ToGrayscale(img)
	want := []uint8{54, 182, 18, 255, 127}
	for x, w := range want {
		if got := gray.GrayAt(x, 0).Y; got != w {
			t.Errorf("BT.709 pixel %d = %d, want %d", x, got, w)
		}
	}

	// Test 50% mid-gray field across all 3 bi-level modes.
	mid := makeSolidPage(64, 64, 300, color.NRGBA{128, 128, 128, 255}).Image
	for _, mode := range []DitherMode{DitherFloydSteinberg, DitherOrderedBayer, DitherThreshold} {
		bw := ToBiLevel(mid, mode)
		blackCount := 0
		for _, v := range bw.Pix {
			if v != 0x00 && v != 0xFF {
				t.Fatalf("mode %s emitted non-binary pixel %d", mode, v)
			}
			if v == 0x00 {
				blackCount++
			}
		}
		ratio := float64(blackCount) / float64(len(bw.Pix))
		switch mode {
		case DitherFloydSteinberg, DitherOrderedBayer:
			if math.Abs(ratio-0.5) > 0.05 {
				t.Errorf("mode %s on 128-gray produced %.2f black density, want ~0.50", mode, ratio)
			}
		case DitherThreshold:
			// 128 >= 128 -> crisp white; test 127 -> crisp black.
			if blackCount != 0 {
				t.Errorf("DitherThreshold on Y=128 produced %d black pixels, want 0", blackCount)
			}
			dark := makeSolidPage(8, 8, 300, color.NRGBA{127, 127, 127, 255}).Image
			darkBW := ToBiLevel(dark, DitherThreshold)
			for _, v := range darkBW.Pix {
				if v != 0x00 {
					t.Fatalf("DitherThreshold on Y=127 emitted white pixel")
				}
			}
		}
	}
}

// ============================================================================
// 5. Page Ranges, N-Up 1/2/4/6/9/16 Geometry, Borders, Orders & F1 Guard
// ============================================================================

func TestParsePageRanges(t *testing.T) {
	got, err := ParsePageRanges("1-3,5,7-9", 10)
	if err != nil {
		t.Fatalf("ParsePageRanges failed: %v", err)
	}
	want := []int{1, 2, 3, 5, 7, 8, 9}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	// Open-ended & empty specs.
	if all, err := ParsePageRanges("", 4); err != nil || len(all) != 4 {
		t.Fatalf("empty range got %v, err=%v", all, err)
	}
	if tail, err := ParsePageRanges("3-", 5); err != nil || len(tail) != 3 || tail[0] != 3 || tail[2] != 5 {
		t.Fatalf("tail range got %v, err=%v", tail, err)
	}

	// Invalid ranges rejected cleanly.
	for _, bad := range []string{"0", "5-2", "11", "abc", "1,,2", "-"} {
		if _, err := ParsePageRanges(bad, 10); !errors.Is(err, ErrInvalidPageRange) {
			t.Errorf("ParsePageRanges(%q) err = %v, want ErrInvalidPageRange", bad, err)
		}
	}
}

func TestImposeNUpAllGridsBordersOrdersAndDoubleImpositionGuard(t *testing.T) {
	// Distinct colored portrait pages so we can verify exact cell placement.
	palette := []color.NRGBA{
		{220, 20, 20, 255},   // Page 1: Red
		{20, 180, 20, 255},   // Page 2: Green
		{20, 60, 220, 255},   // Page 3: Blue
		{220, 180, 20, 255},  // Page 4: Yellow
		{180, 20, 200, 255},  // Page 5: Magenta
		{20, 200, 200, 255},  // Page 6: Cyan
		{100, 100, 100, 255}, // Page 7: Gray
		{240, 120, 20, 255},  // Page 8: Orange
		{120, 60, 180, 255},  // Page 9: Purple
	}
	makePages := func(n int) []PageCanvas {
		out := make([]PageCanvas, n)
		for i := 0; i < n; i++ {
			out[i] = makeSolidPage(100, 140, 72, palette[i%len(palette)])
		}
		return out
	}

	// Verify N-up 1, 2, 4, 6, 9, 16 sheet counts & auto-rotation orientation.
	cases := []struct {
		nup           int
		inPages       int
		wantSheets    int
		wantLandscape bool
	}{
		{1, 3, 3, false},
		{2, 3, 2, true},  // Portrait input -> 2x1 on Landscape sheet
		{4, 5, 2, false}, // 2x2 Portrait
		{6, 7, 2, true},  // 3x2 Landscape
		{9, 10, 2, false},
		{16, 17, 2, false},
	}
	for _, tc := range cases {
		sheets, err := ImposeNUp(makePages(tc.inPages), JobOptions{
			NUp:       tc.nup,
			NUpBorder: true,
			TargetDPI: 72,
		})
		if err != nil {
			t.Fatalf("ImposeNUp(%d) failed: %v", tc.nup, err)
		}
		if len(sheets) != tc.wantSheets {
			t.Errorf("NUp=%d (%d pages): got %d sheets, want %d", tc.nup, tc.inPages, len(sheets), tc.wantSheets)
		}
		b := sheets[0].Image.Bounds()
		gotLandscape := b.Dx() > b.Dy()
		if gotLandscape != tc.wantLandscape {
			t.Errorf("NUp=%d: dims %dx%d landscape=%v, want %v", tc.nup, b.Dx(), b.Dy(), gotLandscape, tc.wantLandscape)
		}
	}

	// Verify ALL 4 reading orders on 4-up (2x2) with 3 populated pages + 1 empty trailing cell (no border on empty cell!).
	orders := []struct {
		order          NUpOrder
		p1Cell, p2Cell int // index in canonical [TL=0, TR=1, BL=2, BR=3]
		emptyCell      int
	}{
		{OrderLRTD, 0, 1, 3}, // P1=TL, P2=TR, P3=BL, Empty=BR
		{OrderRLTD, 1, 0, 2}, // P1=TR, P2=TL, P3=BR, Empty=BL
		{OrderTDLR, 0, 2, 3}, // P1=TL, P2=BL, P3=TR, Empty=BR
		{OrderTDRL, 1, 3, 2}, // P1=TR, P2=BR, P3=TL, Empty=BL
	}
	for _, oc := range orders {
		sheets, err := ImposeNUp(makePages(3), JobOptions{
			NUp:       4,
			NUpOrder:  oc.order,
			NUpBorder: true,
			TargetDPI: 72,
		})
		if err != nil {
			t.Fatalf("ImposeNUp order %s failed: %v", oc.order, err)
		}
		img := sheets[0].Image
		layout, err := ComputeNUpLayout(100, 140, 72, 4, false, OrderLRTD, OrientationAuto)
		if err != nil {
			t.Fatalf("ComputeNUpLayout failed: %v", err)
		}

		// Center of P1's cell must be Red; P2's cell Green.
		c1 := layout.Cells[oc.p1Cell]
		px1 := img.NRGBAAt((c1.Min.X+c1.Max.X)/2, (c1.Min.Y+c1.Max.Y)/2)
		if px1.R < 200 || px1.G > 40 {
			t.Errorf("order %s: P1 cell center = %+v, want Red", oc.order, px1)
		}
		c2 := layout.Cells[oc.p2Cell]
		px2 := img.NRGBAAt((c2.Min.X+c2.Max.X)/2, (c2.Min.Y+c2.Max.Y)/2)
		if px2.G < 160 || px2.R > 40 {
			t.Errorf("order %s: P2 cell center = %+v, want Green", oc.order, px2)
		}
		// Border MUST exist on populated P1 cell corner (#888888) and MUST be absent (white) on empty trailing cell!
		b1 := img.NRGBAAt(c1.Min.X, c1.Min.Y)
		if b1.R != 0x88 || b1.G != 0x88 || b1.B != 0x88 {
			t.Errorf("order %s: populated cell border = %+v, want #888888", oc.order, b1)
		}
		ce := layout.Cells[oc.emptyCell]
		be := img.NRGBAAt(ce.Min.X, ce.Min.Y)
		if be.R != 0xFF || be.G != 0xFF || be.B != 0xFF {
			t.Errorf("order %s: empty trailing cell drew border %+v, want pure white", oc.order, be)
		}
	}

	// F1 Double-Imposition Guard: AlreadyImposed=true MUST pass pages through at 1-up!
	srcPages := makePages(4)
	guarded, err := ImposeNUp(srcPages, JobOptions{
		NUp:            4,
		AlreadyImposed: true,
		TargetDPI:      72,
	})
	if err != nil {
		t.Fatalf("ImposeNUp with AlreadyImposed failed: %v", err)
	}
	if len(guarded) != 4 {
		t.Fatalf("F1 guard failed: got %d pages, want 4 untouched pages", len(guarded))
	}
	if guarded[0].Image != srcPages[0].Image {
		t.Fatalf("F1 guard modified page image when AlreadyImposed=true")
	}
}

// ============================================================================
// 6. Duplex: All 4 Sheet-Back Modes x Long/Short Edge + Odd Padding + Manual
// ============================================================================

func TestHardwareDuplexAll4SheetBackModesAndOddPadding(t *testing.T) {
	red := color.NRGBA{255, 0, 0, 255}
	green := color.NRGBA{0, 255, 0, 255}
	blue := color.NRGBA{0, 0, 255, 255}
	yellow := color.NRGBA{255, 255, 0, 255}

	// Expected Top-Left pixel of back page (originally TL=Red, TR=Green, BL=Blue, BR=Yellow)
	// and expected CrossFeed/Feed header transforms for all 8 combinations.
	tests := []struct {
		mode      DuplexMode
		sheetBack SheetBackMode
		wantTL    color.NRGBA
		wantCF    int32
		wantF     int32
	}{
		{DuplexLongEdge, SheetBackNormal, red, 1, 1},
		{DuplexShortEdge, SheetBackNormal, red, 1, 1},
		{DuplexLongEdge, SheetBackRotated, yellow, -1, -1},     // 180° -> BR moves to TL
		{DuplexShortEdge, SheetBackRotated, red, 1, 1},         // no-op
		{DuplexLongEdge, SheetBackFlipped, blue, 1, -1},        // FlipY -> BL moves to TL
		{DuplexShortEdge, SheetBackFlipped, green, -1, 1},      // FlipX -> TR moves to TL
		{DuplexLongEdge, SheetBackManualTumble, red, 1, 1},     // no-op
		{DuplexShortEdge, SheetBackManualTumble, yellow, -1, -1}, // 180° -> BR moves to TL
	}

	for _, tc := range tests {
		// Pass 3 pages (odd!) to simultaneously assert F4 odd-page blank padding -> 4 pages.
		in := []PageCanvas{
			makeMarkerPage(16, 16, 300, color.NRGBA{255, 255, 255, 255}),
			makeMarkerPage(16, 16, 300, color.NRGBA{255, 255, 255, 255}),
			makeMarkerPage(16, 16, 300, color.NRGBA{255, 255, 255, 255}),
		}
		out := ApplyHardwareDuplex(in, tc.mode, tc.sheetBack)
		if len(out) != 4 {
			t.Fatalf("%s/%s: len=%d, want 4 (odd blank padding)", tc.mode, tc.sheetBack, len(out))
		}
		// Front page (0) always untouched (+1/+1, TL=Red).
		if out[0].CrossFeedTransform != 1 || out[0].FeedTransform != 1 || out[0].Image.NRGBAAt(0, 0) != red {
			t.Errorf("%s/%s: front page modified unexpectedly", tc.mode, tc.sheetBack)
		}
		// Back page (1) transformed according to exact matrix.
		if out[1].CrossFeedTransform != tc.wantCF || out[1].FeedTransform != tc.wantF {
			t.Errorf("%s/%s: back transforms = (%d,%d), want (%d,%d)",
				tc.mode, tc.sheetBack, out[1].CrossFeedTransform, out[1].FeedTransform, tc.wantCF, tc.wantF)
		}
		if gotTL := out[1].Image.NRGBAAt(0, 0); gotTL != tc.wantTL {
			t.Errorf("%s/%s: back TL pixel = %+v, want %+v", tc.mode, tc.sheetBack, gotTL, tc.wantTL)
		}
		// Padded page (3) MUST be pure white.
		for i, v := range out[3].Image.Pix {
			if v != 0xFF {
				t.Fatalf("%s/%s: padded blank page byte %d = %02X, want 0xFF", tc.mode, tc.sheetBack, i, v)
			}
		}
	}
}

func TestSplitManualDuplexOddAndEvenShortEdge(t *testing.T) {
	pages := []PageCanvas{
		makeMarkerPage(12, 12, 300, color.NRGBA{255, 255, 255, 255}), // P1
		makeMarkerPage(12, 12, 300, color.NRGBA{255, 255, 255, 255}), // P2
		makeMarkerPage(12, 12, 300, color.NRGBA{255, 255, 255, 255}), // P3
	}

	odd, even, removeLast := SplitManualDuplex(pages, false)
	if len(odd) != 2 || len(even) != 1 || !removeLast {
		t.Fatalf("3-page long-edge manual split: odd=%d even=%d removeLast=%v", len(odd), len(even), removeLast)
	}
	if even[0].Image.NRGBAAt(0, 0) != (color.NRGBA{255, 0, 0, 255}) {
		t.Errorf("long-edge manual even pass should stay upright")
	}

	// Short-edge manual duplex rotates Pass 2 pages 180° (BR Yellow moves to TL).
	_, evenShort, removeLastShort := SplitManualDuplex(pages, true)
	if !removeLastShort || len(evenShort) != 1 {
		t.Fatalf("3-page short-edge manual split failed")
	}
	if got := evenShort[0].Image.NRGBAAt(0, 0); got != (color.NRGBA{255, 255, 0, 255}) {
		t.Errorf("short-edge manual even pass TL = %+v, want Yellow (rotated 180)", got)
	}

	// 4 pages -> removeLastOddSheet MUST be false.
	pages4 := append(pages, makeMarkerPage(12, 12, 300, color.NRGBA{255, 255, 255, 255}))
	odd4, even4, removeLast4 := SplitManualDuplex(pages4, false)
	if len(odd4) != 2 || len(even4) != 2 || removeLast4 {
		t.Fatalf("4-page manual split: odd=%d even=%d removeLast=%v", len(odd4), len(even4), removeLast4)
	}
}

// ============================================================================
// 7. Ingress (PNG, JPEG, Text, TestPage, PDF Stub) & End-to-End Pipeline
// ============================================================================

func TestIngressDecodersTextTestPageAndPDFStub(t *testing.T) {
	// PNG round-trip via DecodeInput.
	src := makeMarkerPage(20, 16, 150, color.NRGBA{240, 240, 240, 255})
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, src.Image); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	pngPages, err := DecodeInput(bytes.NewReader(pngBuf.Bytes()), FormatPNG, JobOptions{TargetDPI: 150})
	if err != nil || len(pngPages) != 1 {
		t.Fatalf("DecodeInput PNG failed: pages=%d err=%v", len(pngPages), err)
	}
	if !bytes.Equal(pngPages[0].Image.Pix, src.Image.Pix) {
		t.Errorf("PNG ingress pixel mismatch")
	}

	// JPEG round-trip via format sniffing ("").
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, src.Image, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	jpgPages, err := DecodeInput(bytes.NewReader(jpgBuf.Bytes()), "", JobOptions{TargetDPI: 150})
	if err != nil || len(jpgPages) != 1 || jpgPages[0].Image.Bounds().Dx() != 20 {
		t.Fatalf("DecodeInput sniffed JPEG failed: pages=%d err=%v", len(jpgPages), err)
	}

	// Plain text rendering with pagination (\f form-feed) and non-white ink verification.
	txt := "Hello OpenPrinterDriver!\nLine 2 with\ttab.\fPage 2 content."
	txtPages, err := DecodeInput(strings.NewReader(txt), FormatTextPlain, JobOptions{TargetDPI: 72, MediaName: "Letter"})
	if err != nil {
		t.Fatalf("DecodeInput text/plain failed: %v", err)
	}
	if len(txtPages) != 2 {
		t.Fatalf("text/plain with form-feed got %d pages, want 2", len(txtPages))
	}
	for i, p := range txtPages {
		if !hasNonWhitePixels(p.Image) {
			t.Errorf("text page %d rendered completely blank", i+1)
		}
	}

	// Diagnostic Test Page generation across Color & Grayscale.
	tpColor := GenerateTestPage("HP Smart Tank 670", "opd-hp-670", 72, "Letter", ColorModeColor)
	if tpColor.Image.Bounds().Dx() != 612 || tpColor.Image.Bounds().Dy() != 792 {
		t.Fatalf("Letter @ 72 DPI test page = %dx%d, want 612x792", tpColor.Image.Bounds().Dx(), tpColor.Image.Bounds().Dy())
	}
	if !hasChromaticPixels(tpColor.Image) {
		t.Errorf("color test page missing chromatic swatch pixels")
	}
	tpGray := GenerateTestPage("HP Smart Tank 670", "opd-hp-670", 72, "A4", ColorModeGrayscale)
	if hasChromaticPixels(tpGray.Image) {
		t.Errorf("grayscale test page contains chromatic pixels")
	}

	// PDF stub returns typed ErrPDFRasterizerUnavailable.
	_, err = DecodeInput(strings.NewReader("%PDF-1.7\n"), FormatPDF, JobOptions{})
	if !errors.Is(err, ErrPDFRasterizerUnavailable) {
		t.Fatalf("PDF decode err = %v, want ErrPDFRasterizerUnavailable", err)
	}
}

func TestEndToEndPipelineInvariants(t *testing.T) {
	// Encode a 3-page PWG input stream -> Process with page range "1-3", N-up 1,
	// Grayscale (F3), Hardware Duplex Long-Edge + Rotated sheet-back (F4: odd pad -> 4 pages),
	// Copies=2 on CP1 printer (F5: software unroll -> 8 pages, DownstreamCopies=1, NumCopies=1!).
	inPages := []PageCanvas{
		makeMarkerPage(32, 48, 72, color.NRGBA{255, 255, 255, 255}),
		makeMarkerPage(32, 48, 72, color.NRGBA{255, 255, 255, 255}),
		makeMarkerPage(32, 48, 72, color.NRGBA{255, 255, 255, 255}),
	}
	var inBuf bytes.Buffer
	if err := EncodePWG(&inBuf, inPages, JobOptions{ColorMode: ColorModeColor, TargetDPI: 72}); err != nil {
		t.Fatalf("seed EncodePWG failed: %v", err)
	}

	var outBuf bytes.Buffer
	res, err := Process(context.Background(), bytes.NewReader(inBuf.Bytes()), FormatPWGRaster, JobOptions{
		ColorMode:         ColorModeGrayscale,
		Duplex:            DuplexLongEdge,
		SheetBack:         SheetBackRotated,
		NUp:               1,
		PageRanges:        "1-3",
		Copies:            2,
		Collate:           true,
		TargetDPI:         72,
		OutputFormat:      FormatPWGRaster,
		HardwareDuplex:    true,
		HardwareCopiesMax: 1, // Forces software copy unrolling!
	}, &outBuf)
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	if res.InputPageCount != 3 || res.PageCount != 8 {
		t.Fatalf("counts = (in=%d, out=%d), want (3, 8)", res.InputPageCount, res.PageCount)
	}
	if res.DownstreamNUp != 1 {
		t.Errorf("DownstreamNUp = %d, want 1 (F1)", res.DownstreamNUp)
	}
	if res.DownstreamCopies != 1 {
		t.Errorf("DownstreamCopies = %d, want 1 after unrolling (F5)", res.DownstreamCopies)
	}
	if res.DownstreamColorMode != "monochrome" {
		t.Errorf("DownstreamColorMode = %q, want monochrome (F3)", res.DownstreamColorMode)
	}
	if res.DownstreamSides != string(DuplexLongEdge) {
		t.Errorf("DownstreamSides = %q, want two-sided-long-edge", res.DownstreamSides)
	}

	dec, err := DecodePWGWithHeaders(bytes.NewReader(outBuf.Bytes()))
	if err != nil {
		t.Fatalf("DecodePWGWithHeaders output failed: %v", err)
	}
	if len(dec) != 8 {
		t.Fatalf("decoded %d pages, want 8", len(dec))
	}
	for i, p := range dec {
		if p.Header.NumCopies != 1 {
			t.Errorf("page %d NumCopies = %d, want 1 (F5)", i, p.Header.NumCopies)
		}
		if p.Header.ColorSpace != PWGColorSpaceSGray {
			t.Errorf("page %d ColorSpace = %d, want sgray_8", i, p.Header.ColorSpace)
		}
		if i%2 == 1 && (p.Header.CrossFeedTransform != -1 || p.Header.FeedTransform != -1) {
			t.Errorf("even page %d transforms = (%d,%d), want (-1,-1)", i, p.Header.CrossFeedTransform, p.Header.FeedTransform)
		}
	}
	// Verify Page 3 (index 3) and Page 7 (index 7) are pure white blank duplex pads so Copy 2 starts on fresh sheet front!
	for _, blankIdx := range []int{3, 7} {
		if hasNonWhitePixels(dec[blankIdx].Canvas.Image) {
			t.Errorf("duplex pad page index %d should be blank white", blankIdx)
		}
	}
}

func hasNonWhitePixels(img *image.NRGBA) bool {
	for i := 0; i < len(img.Pix); i += 4 {
		if img.Pix[i] != 0xFF || img.Pix[i+1] != 0xFF || img.Pix[i+2] != 0xFF {
			return true
		}
	}
	return false
}

func hasChromaticPixels(img *image.NRGBA) bool {
	for i := 0; i < len(img.Pix); i += 4 {
		if img.Pix[i] != img.Pix[i+1] || img.Pix[i+1] != img.Pix[i+2] {
			return true
		}
	}
	return false
}

// ============================================================================
// CSO-02 Security Regression Tests & Shared DetectFormat
// ============================================================================

func TestRenderPlainTextFormFeedOOMBombBlocked(t *testing.T) {
	if MaxPagesPerJob != 1000 {
		t.Fatalf("MaxPagesPerJob = %d, want 1000 (PLAN.md S7)", MaxPagesPerJob)
	}

	// 1. 999 form-feed bytes = 1,000 pages (<= MaxPagesPerJob) at 300 DPI Letter (~33.66 MB/page -> ~33.6 GB!).
	//    MUST be blocked immediately by cumulative MaxTotalDecodedBytes (512 MiB) without OOM!
	bomb := strings.Repeat("\f", 999)
	start := time.Now()
	_, err := RenderPlainText(strings.NewReader(bomb), JobOptions{
		TargetDPI: 300,
		MediaName: "Letter",
	})
	if !errors.Is(err, ErrTotalBytesExceeded) {
		t.Fatalf("RenderPlainText(999 form-feeds @ 300 DPI Letter) err = %v, want ErrTotalBytesExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("RenderPlainText OOM bomb took too long (%v); should reject before allocating canvases", elapsed)
	}

	// 2. Exceeding MaxPagesPerJob (1000) even at tiny DPI (where memory < 512 MiB) MUST fail with ErrTooManyPages.
	manyPages := strings.Repeat("\f", MaxPagesPerJob+1)
	_, err = RenderPlainText(strings.NewReader(manyPages), JobOptions{
		TargetDPI: 20,
		MediaName: "4x6",
	})
	if !errors.Is(err, ErrTooManyPages) {
		t.Fatalf("RenderPlainText(>MaxPagesPerJob @ 20 DPI) err = %v, want ErrTooManyPages", err)
	}
}

func TestImposeNUpOOMBombBlocked(t *testing.T) {
	// 1,000 tiny 1x1 input pages (total 4 KB) imposed 2-up onto 300 DPI Letter sheets
	// would allocate 500 * 33.66 MB = ~16.8 GB without cumulative memory tracking!
	tiny := makeSolidPage(1, 1, 72, color.NRGBA{255, 255, 255, 255})
	pages := make([]PageCanvas, MaxPagesPerJob)
	for i := range pages {
		pages[i] = tiny
	}

	start := time.Now()
	_, err := ImposeNUp(pages, JobOptions{
		NUp:       2,
		TargetDPI: 300,
		MediaName: "Letter",
	})
	if !errors.Is(err, ErrTotalBytesExceeded) {
		t.Fatalf("ImposeNUp(1000x 1x1 -> 300 DPI Letter 2-up) err = %v, want ErrTotalBytesExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("ImposeNUp OOM bomb took too long (%v); should reject before allocating sheets", elapsed)
	}

	// End-to-end via Process with 100 1x1 PWG pages -> 50 Letter sheets @ 300 DPI (~1.68 GB) MUST also be blocked.
	var pwgBuf bytes.Buffer
	if err := EncodePWG(&pwgBuf, pages[:100], JobOptions{ColorMode: ColorModeGrayscale, TargetDPI: 72}); err != nil {
		t.Fatalf("EncodePWG seed: %v", err)
	}
	var out bytes.Buffer
	_, err = Process(context.Background(), bytes.NewReader(pwgBuf.Bytes()), FormatPWGRaster, JobOptions{
		NUp:          2,
		TargetDPI:    300,
		MediaName:    "Letter",
		OutputFormat: FormatPWGRaster,
	}, &out)
	if !errors.Is(err, ErrTotalBytesExceeded) {
		t.Fatalf("Process N-up OOM bomb err = %v, want ErrTotalBytesExceeded", err)
	}
}

func TestUnrollCopiesIntOverflowBlocked(t *testing.T) {
	twoPages := []PageCanvas{
		makeSolidPage(4, 4, 72, color.NRGBA{255, 255, 255, 255}),
		makeSolidPage(4, 4, 72, color.NRGBA{255, 255, 255, 255}),
	}

	// Signed int overflow vectors (math.MaxInt/2 + 1 with 2 pages wraps negative without guard!)
	// plus out-of-range copy counts (<1 or >999).
	badCopies := []int{
		math.MinInt,
		-1,
		0,
		MaxCopiesPerJob + 1,
		math.MaxInt/2 + 1,
		math.MaxInt,
	}
	for _, cp := range badCopies {
		if _, err := unrollCopies(twoPages, cp, true, false); !errors.Is(err, ErrInvalidCopies) {
			t.Errorf("unrollCopies(2 pages, copies=%d) err = %v, want ErrInvalidCopies", cp, err)
		}
	}

	// Valid copy count (<=999) whose product exceeds MaxPagesPerJob (3 * 400 = 1200 > 1000) MUST return ErrTooManyPages.
	threePages := append(append([]PageCanvas(nil), twoPages...), twoPages[0])
	if _, err := unrollCopies(threePages, 400, true, false); !errors.Is(err, ErrTooManyPages) {
		t.Errorf("unrollCopies(3 pages, 400 copies) err = %v, want ErrTooManyPages", err)
	}

	// Process MUST reject negative and >999 copies (including overflow vector) before decode/unroll.
	for _, cp := range []int{-5, MaxCopiesPerJob + 1, math.MaxInt/2 + 1, math.MaxInt} {
		var out bytes.Buffer
		_, err := Process(context.Background(), strings.NewReader("hello"), FormatTextPlain, JobOptions{
			Copies:       cp,
			TargetDPI:    72,
			OutputFormat: FormatPWGRaster,
		}, &out)
		if !errors.Is(err, ErrInvalidCopies) {
			t.Errorf("Process(copies=%d) err = %v, want ErrInvalidCopies", cp, err)
		}
	}
}

type cancelAfterNReadsReader struct {
	r      io.Reader
	cancel context.CancelFunc
	reads  int
	limit  int
}

func (c *cancelAfterNReadsReader) Read(p []byte) (int, error) {
	c.reads++
	if c.reads >= c.limit {
		c.cancel()
	}
	return c.r.Read(p)
}

func TestProcessRespectsContextCancel(t *testing.T) {
	// Build a multi-page PWG stream so decode, impose, color/dither, and encode loops iterate.
	pages := make([]PageCanvas, 4)
	for i := range pages {
		pages[i] = makeMarkerPage(128, 128, 72, color.NRGBA{200, 150, 100, 255})
	}
	var seedPWG bytes.Buffer
	if err := EncodePWG(&seedPWG, pages, JobOptions{ColorMode: ColorModeColor, TargetDPI: 72}); err != nil {
		t.Fatalf("seed EncodePWG: %v", err)
	}

	// 1. Pre-cancelled context MUST fail immediately with context.Canceled.
	ctxCancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := Process(ctxCancelled, bytes.NewReader(seedPWG.Bytes()), FormatPWGRaster, JobOptions{
		ColorMode:    ColorModeBiLevel,
		OutputFormat: FormatPWGRaster,
	}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Process(pre-cancelled) err = %v, want context.Canceled", err)
	}

	// 2. Context cancelled mid-decode MUST stop and return context.Canceled.
	ctxMid, cancelMid := context.WithCancel(context.Background())
	defer cancelMid()
	slowR := &cancelAfterNReadsReader{r: bytes.NewReader(seedPWG.Bytes()), cancel: cancelMid, limit: 1}
	if _, err := Process(ctxMid, slowR, FormatPWGRaster, JobOptions{
		ColorMode:    ColorModeBiLevel,
		OutputFormat: FormatPWGRaster,
	}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Process(mid-decode cancel) err = %v, want context.Canceled", err)
	}

	// 3. Direct internal decode/impose/dither/encode loops MUST honor cancelled contexts.
	if _, err := decodePWGCtx(ctxCancelled, bytes.NewReader(seedPWG.Bytes()), 0); !errors.Is(err, context.Canceled) {
		t.Errorf("decodePWGCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if _, err := imposeNUpCtx(ctxCancelled, pages, JobOptions{NUp: 2, TargetDPI: 72}, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("imposeNUpCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if _, err := toBiLevelCtx(ctxCancelled, pages[0].Image, DitherFloydSteinberg); !errors.Is(err, context.Canceled) {
		t.Errorf("toBiLevelCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if err := encodePWGCtx(ctxCancelled, &bytes.Buffer{}, pages, JobOptions{ColorMode: ColorModeColor}, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("encodePWGCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if err := encodeURFCtx(ctxCancelled, &bytes.Buffer{}, pages, JobOptions{ColorMode: ColorModeColor}, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("encodeURFCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if err := encodePCLmCtx(ctxCancelled, &bytes.Buffer{}, pages, JobOptions{ColorMode: ColorModeColor}, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("encodePCLmCtx(cancelled) err = %v, want context.Canceled", err)
	}
	if err := encodePCL5eCtx(ctxCancelled, &bytes.Buffer{}, pages, JobOptions{TargetDPI: 300}, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("encodePCL5eCtx(cancelled) err = %v, want context.Canceled", err)
	}

	// 4. Per-page timeout cap inside Process (DefaultPerPageTimeout = 30s).
	if DefaultPerPageTimeout != 30*time.Second {
		t.Fatalf("DefaultPerPageTimeout = %v, want 30s", DefaultPerPageTimeout)
	}
	origTimeout := defaultPerPageTimeout
	defaultPerPageTimeout = 1 * time.Nanosecond
	defer func() { defaultPerPageTimeout = origTimeout }()

	largePage := makeMarkerPage(256, 256, 72, color.NRGBA{120, 130, 140, 255})
	var largePWG bytes.Buffer
	if err := EncodePWG(&largePWG, []PageCanvas{largePage}, JobOptions{ColorMode: ColorModeColor, TargetDPI: 72}); err != nil {
		t.Fatalf("EncodePWG large: %v", err)
	}
	if _, err := Process(context.Background(), bytes.NewReader(largePWG.Bytes()), FormatPWGRaster, JobOptions{
		ColorMode:    ColorModeBiLevel,
		DitherMode:   DitherFloydSteinberg,
		OutputFormat: FormatPWGRaster,
	}, &bytes.Buffer{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Process(1ns per-page timeout) err = %v, want context.DeadlineExceeded", err)
	}
}

func TestDetectFormat(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		peek     []byte
		want     string
	}{
		{"pwg_magic", "doc.bin", []byte("RaS2\x00\x00"), FormatPWGRaster},
		{"urf_magic", "doc.bin", []byte("UNIRAST\x00\x00\x00\x00\x01"), FormatURF},
		{"png_magic_beats_txt_ext", "spoofed.txt", []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0}, FormatPNG},
		{"jpeg_magic", "photo", []byte{0xFF, 0xD8, 0xFF, 0xE0}, FormatJPEG},
		{"pdf_magic", "file.txt", []byte("%PDF-1.7\n"), FormatPDF},
		{"ext_pwg", "page.PWG", nil, FormatPWGRaster},
		{"ext_urf", "page.urf", nil, FormatURF},
		{"ext_png", "photo.png", nil, FormatPNG},
		{"ext_jpg", "photo.JPG", nil, FormatJPEG},
		{"ext_jpeg", "photo.jpeg", nil, FormatJPEG},
		{"ext_pdf", "doc.pdf", nil, FormatPDF},
		{"ext_txt", "notes.txt", nil, FormatTextPlain},
		{"ext_log", "daemon.log", nil, FormatTextPlain},
		{"ext_md", "README.md", nil, FormatTextPlain},
		{"ext_csv", "table.csv", nil, FormatTextPlain},
		{"unknown", "archive.zip", []byte("PK\x03\x04"), ""},
		{"empty", "", nil, ""},
	}
	for _, tc := range cases {
		if got := DetectFormat(tc.filename, tc.peek); got != tc.want {
			t.Errorf("DetectFormat(%s: %q, %x) = %q, want %q", tc.name, tc.filename, tc.peek, got, tc.want)
		}
	}
}
