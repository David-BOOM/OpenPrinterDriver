package raster

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"math"
	"time"
)

// PWG 5102.4 wire format constants.
const (
	PWGSyncWord   = "RaS2"
	PWGHeaderSize = 1796

	// PWG 5102.4 ColorSpace values (offset 400).
	PWGColorSpaceRGB      uint32 = 1
	PWGColorSpaceBlack    uint32 = 3  // Subtractive: bit 1 = black ink, bit 0 = white paper
	PWGColorSpaceCMYK     uint32 = 6  // Subtractive
	PWGColorSpaceSGray    uint32 = 18 // Additive: 0 = black, 255 = white
	PWGColorSpaceSRGB     uint32 = 19 // Additive: 0 = black, 255 = white
	PWGColorSpaceAdobeRGB uint32 = 20 // Additive

	// PWG 5102.4 ColorOrder value (offset 396).
	PWGColorOrderChunky uint32 = 0
)

// PWGPageHeader represents the exact 1796-byte Big-Endian PWG 5102.4 page header.
type PWGPageHeader struct {
	PwgRaster            string    // Offset 0..63 ("PwgRaster")
	MediaColor           string    // Offset 64..127
	MediaType            string    // Offset 128..191
	PrintContentOptimize string    // Offset 192..255
	CutMedia             uint32    // Offset 268..271
	Duplex               uint32    // Offset 272..275 (0=false, 1=true)
	HWResolution         [2]uint32 // Offset 276..283 ([CrossFeedDPI, FeedDPI])
	InsertSheet          uint32    // Offset 300..303
	Jog                  uint32    // Offset 304..307
	LeadingEdge          uint32    // Offset 308..311
	MediaPosition        uint32    // Offset 324..327
	MediaWeightMetric    uint32    // Offset 328..331
	NumCopies            uint32    // Offset 340..343 (always 1 on encode; F5 invariant)
	Orientation          uint32    // Offset 344..347
	PageSize             [2]uint32 // Offset 352..359 ([WidthPt, HeightPt])
	Tumble               uint32    // Offset 368..371 (0=long-edge/simplex, 1=short-edge)
	Width                uint32    // Offset 372..375
	Height               uint32    // Offset 376..379
	BitsPerColor         uint32    // Offset 384..387 (1, 8, 16)
	BitsPerPixel         uint32    // Offset 388..391 (1, 8, 24, 32, 48)
	BytesPerLine         uint32    // Offset 392..395 ((BitsPerPixel*Width + 7)/8)
	ColorOrder           uint32    // Offset 396..399 (MUST be 0)
	ColorSpace           uint32    // Offset 400..403 (3=Black, 18=SGray, 19=SRGB, ...)
	NumColors            uint32    // Offset 420..423 (1, 3, 4)
	TotalPageCount       uint32    // Offset 452..455
	CrossFeedTransform   int32     // Offset 456..459 (+1 or -1)
	FeedTransform        int32     // Offset 460..463 (+1 or -1)
	ImageBoxLeft         uint32    // Offset 464..467
	ImageBoxTop          uint32    // Offset 468..471
	ImageBoxRight        uint32    // Offset 472..475
	ImageBoxBottom       uint32    // Offset 476..479
	AlternatePrimary     uint32    // Offset 480..483 (0xFFFFFFFF default)
	PrintQuality         uint32    // Offset 484..487 (0=default, 3=draft, 4=normal, 5=high)
	VendorIdentifier     uint32    // Offset 508..511
	VendorLength         uint32    // Offset 512..515 (0..1088)
	VendorData           []byte    // Offset 516..1603
	RenderingIntent      string    // Offset 1668..1731
	PageSizeName         string    // Offset 1732..1795
}

// PWGPage pairs a decoded PWG 5102.4 header with its decoded PageCanvas.
type PWGPage struct {
	Header PWGPageHeader
	Canvas PageCanvas
}

// MarshalBinary encodes h into an exact 1796-byte Big-Endian PWG 5102.4 page header.
func (h PWGPageHeader) MarshalBinary() ([]byte, error) {
	buf := make([]byte, PWGHeaderSize)

	magic := h.PwgRaster
	if magic == "" {
		magic = "PwgRaster"
	}
	writeCString(buf[0:64], magic)
	writeCString(buf[64:128], h.MediaColor)
	writeCString(buf[128:192], h.MediaType)
	writeCString(buf[192:256], h.PrintContentOptimize)

	be := binary.BigEndian
	be.PutUint32(buf[268:272], h.CutMedia)
	be.PutUint32(buf[272:276], h.Duplex)
	be.PutUint32(buf[276:280], h.HWResolution[0])
	be.PutUint32(buf[280:284], h.HWResolution[1])
	be.PutUint32(buf[300:304], h.InsertSheet)
	be.PutUint32(buf[304:308], h.Jog)
	be.PutUint32(buf[308:312], h.LeadingEdge)
	be.PutUint32(buf[324:328], h.MediaPosition)
	be.PutUint32(buf[328:332], h.MediaWeightMetric)
	be.PutUint32(buf[340:344], h.NumCopies)
	be.PutUint32(buf[344:348], h.Orientation)
	be.PutUint32(buf[352:356], h.PageSize[0])
	be.PutUint32(buf[356:360], h.PageSize[1])
	be.PutUint32(buf[368:372], h.Tumble)
	be.PutUint32(buf[372:376], h.Width)
	be.PutUint32(buf[376:380], h.Height)
	be.PutUint32(buf[384:388], h.BitsPerColor)
	be.PutUint32(buf[388:392], h.BitsPerPixel)
	be.PutUint32(buf[392:396], h.BytesPerLine)
	be.PutUint32(buf[396:400], h.ColorOrder)
	be.PutUint32(buf[400:404], h.ColorSpace)
	be.PutUint32(buf[420:424], h.NumColors)
	be.PutUint32(buf[452:456], h.TotalPageCount)
	be.PutUint32(buf[456:460], uint32(h.CrossFeedTransform))
	be.PutUint32(buf[460:464], uint32(h.FeedTransform))
	be.PutUint32(buf[464:468], h.ImageBoxLeft)
	be.PutUint32(buf[468:472], h.ImageBoxTop)
	be.PutUint32(buf[472:476], h.ImageBoxRight)
	be.PutUint32(buf[476:480], h.ImageBoxBottom)
	be.PutUint32(buf[480:484], h.AlternatePrimary)
	be.PutUint32(buf[484:488], h.PrintQuality)
	be.PutUint32(buf[508:512], h.VendorIdentifier)

	if len(h.VendorData) > 1088 {
		return nil, fmt.Errorf("%w: vendor data %d exceeds 1088 bytes", ErrCorruptStream, len(h.VendorData))
	}
	vLen := h.VendorLength
	if vLen == 0 && len(h.VendorData) > 0 {
		vLen = uint32(len(h.VendorData))
	}
	if vLen > 1088 {
		return nil, fmt.Errorf("%w: vendor length %d exceeds 1088", ErrCorruptStream, vLen)
	}
	be.PutUint32(buf[512:516], vLen)
	copy(buf[516:1604], h.VendorData)

	writeCString(buf[1668:1732], h.RenderingIntent)
	writeCString(buf[1732:1796], h.PageSizeName)
	return buf, nil
}

// DecodePWGHeader parses and validates an exact 1796-byte Big-Endian PWG 5102.4 header.
func DecodePWGHeader(buf []byte) (PWGPageHeader, error) {
	if len(buf) != PWGHeaderSize {
		return PWGPageHeader{}, fmt.Errorf("%w: header length %d != %d", ErrCorruptStream, len(buf), PWGHeaderSize)
	}

	be := binary.BigEndian
	h := PWGPageHeader{
		PwgRaster:            readCString(buf[0:64]),
		MediaColor:           readCString(buf[64:128]),
		MediaType:            readCString(buf[128:192]),
		PrintContentOptimize: readCString(buf[192:256]),
		CutMedia:             be.Uint32(buf[268:272]),
		Duplex:               be.Uint32(buf[272:276]),
		HWResolution:         [2]uint32{be.Uint32(buf[276:280]), be.Uint32(buf[280:284])},
		InsertSheet:          be.Uint32(buf[300:304]),
		Jog:                  be.Uint32(buf[304:308]),
		LeadingEdge:          be.Uint32(buf[308:312]),
		MediaPosition:        be.Uint32(buf[324:328]),
		MediaWeightMetric:    be.Uint32(buf[328:332]),
		NumCopies:            be.Uint32(buf[340:344]),
		Orientation:          be.Uint32(buf[344:348]),
		PageSize:             [2]uint32{be.Uint32(buf[352:356]), be.Uint32(buf[356:360])},
		Tumble:               be.Uint32(buf[368:372]),
		Width:                be.Uint32(buf[372:376]),
		Height:               be.Uint32(buf[376:380]),
		BitsPerColor:         be.Uint32(buf[384:388]),
		BitsPerPixel:         be.Uint32(buf[388:392]),
		BytesPerLine:         be.Uint32(buf[392:396]),
		ColorOrder:           be.Uint32(buf[396:400]),
		ColorSpace:           be.Uint32(buf[400:404]),
		NumColors:            be.Uint32(buf[420:424]),
		TotalPageCount:       be.Uint32(buf[452:456]),
		CrossFeedTransform:   int32(be.Uint32(buf[456:460])),
		FeedTransform:        int32(be.Uint32(buf[460:464])),
		ImageBoxLeft:         be.Uint32(buf[464:468]),
		ImageBoxTop:          be.Uint32(buf[468:472]),
		ImageBoxRight:        be.Uint32(buf[472:476]),
		ImageBoxBottom:       be.Uint32(buf[476:480]),
		AlternatePrimary:     be.Uint32(buf[480:484]),
		PrintQuality:         be.Uint32(buf[484:488]),
		VendorIdentifier:     be.Uint32(buf[508:512]),
		VendorLength:         be.Uint32(buf[512:516]),
		RenderingIntent:      readCString(buf[1668:1732]),
		PageSizeName:         readCString(buf[1732:1796]),
	}

	if h.PwgRaster != "PwgRaster" {
		return PWGPageHeader{}, fmt.Errorf("%w: unexpected PwgRaster signature %q", ErrCorruptStream, h.PwgRaster)
	}
	if h.Width == 0 || h.Height == 0 || h.Width > MaxPageDim || h.Height > MaxPageDim {
		return PWGPageHeader{}, fmt.Errorf("%w: %dx%d", ErrInvalidDimensions, h.Width, h.Height)
	}
	if h.HWResolution[0] == 0 || h.HWResolution[1] == 0 || h.HWResolution[0] > MaxDPI || h.HWResolution[1] > MaxDPI {
		return PWGPageHeader{}, fmt.Errorf("%w: resolution %dx%d", ErrInvalidDPI, h.HWResolution[0], h.HWResolution[1])
	}
	if h.ColorOrder != PWGColorOrderChunky {
		return PWGPageHeader{}, fmt.Errorf("%w: unsupported ColorOrder %d (must be 0)", ErrCorruptStream, h.ColorOrder)
	}
	if h.BitsPerColor != 1 && h.BitsPerColor != 8 && h.BitsPerColor != 16 {
		return PWGPageHeader{}, fmt.Errorf("%w: unsupported BitsPerColor %d", ErrCorruptStream, h.BitsPerColor)
	}
	if h.NumColors != 1 && h.NumColors != 3 && h.NumColors != 4 {
		return PWGPageHeader{}, fmt.Errorf("%w: unsupported NumColors %d", ErrCorruptStream, h.NumColors)
	}
	if h.BitsPerPixel != h.BitsPerColor*h.NumColors {
		return PWGPageHeader{}, fmt.Errorf("%w: BitsPerPixel %d != BitsPerColor(%d)*NumColors(%d)", ErrCorruptStream, h.BitsPerPixel, h.BitsPerColor, h.NumColors)
	}

	expectedBPL := (uint64(h.BitsPerPixel)*uint64(h.Width) + 7) / 8
	if expectedBPL == 0 || expectedBPL > MaxScanlineBytes || uint64(h.BytesPerLine) != expectedBPL {
		return PWGPageHeader{}, fmt.Errorf("%w: BytesPerLine %d != expected %d", ErrScanlineTooLarge, h.BytesPerLine, expectedBPL)
	}
	unitBytes := pwgUnitBytes(h.BitsPerPixel)
	if int(h.BytesPerLine)%unitBytes != 0 {
		return PWGPageHeader{}, fmt.Errorf("%w: BytesPerLine %d not aligned to unit %d", ErrCorruptStream, h.BytesPerLine, unitBytes)
	}
	if h.VendorLength > 1088 {
		return PWGPageHeader{}, fmt.Errorf("%w: VendorLength %d > 1088", ErrCorruptStream, h.VendorLength)
	}
	if h.VendorLength > 0 {
		h.VendorData = append([]byte(nil), buf[516:516+h.VendorLength]...)
	}

	if err := validatePWGColorSpace(h.ColorSpace, h.BitsPerColor, h.NumColors); err != nil {
		return PWGPageHeader{}, err
	}
	if err := ValidateDimensions(int(h.Width), int(h.Height), int(h.HWResolution[0])); err != nil {
		return PWGPageHeader{}, err
	}
	return h, nil
}

func validatePWGColorSpace(cs, bpc, numColors uint32) error {
	switch cs {
	case PWGColorSpaceBlack:
		if numColors != 1 || (bpc != 1 && bpc != 8) {
			return fmt.Errorf("%w: Black colorspace requires 1 channel (1 or 8 bpc)", ErrCorruptStream)
		}
	case PWGColorSpaceSGray:
		if numColors != 1 || (bpc != 8 && bpc != 16) {
			return fmt.Errorf("%w: SGray colorspace requires 1 channel (8 or 16 bpc)", ErrCorruptStream)
		}
	case PWGColorSpaceSRGB, PWGColorSpaceRGB, PWGColorSpaceAdobeRGB:
		if numColors != 3 || (bpc != 8 && bpc != 16) {
			return fmt.Errorf("%w: RGB colorspace requires 3 channels (8 or 16 bpc)", ErrCorruptStream)
		}
	case PWGColorSpaceCMYK:
		if numColors != 4 || bpc != 8 {
			return fmt.Errorf("%w: CMYK colorspace requires 4 channels (8 bpc)", ErrCorruptStream)
		}
	default:
		return fmt.Errorf("%w: unsupported PWG ColorSpace %d", ErrCorruptStream, cs)
	}
	return nil
}

func pwgUnitBytes(bpp uint32) int {
	u := int(bpp / 8)
	if u < 1 {
		return 1
	}
	return u
}

// EncodePWG writes pages as a strict PWG 5102.4 Big-Endian raster stream to w.
//
// Enforces F2 and F5 invariants:
//   - black_1 (ColorSpace=3, 1bpc/1bpp) uses subtractive polarity (bit 1=black, 0=white)
//     and is ONLY emitted when opts.ColorMode == ColorModeBiLevel && opts.SupportsBlack1.
//   - If opts.SupportsBlack1 == false in ColorModeBiLevel, encodes crisp 0x00/0xFF pixels
//     in additive sgray_8 (ColorSpace=18) so printers never invert to solid black.
//   - NumCopies is ALWAYS 1 in the PWG header (F5 invariant).
//   - PackBits NEVER emits control byte 0x80.
func EncodePWG(w io.Writer, pages []PageCanvas, opts JobOptions) error {
	return encodePWGCtx(context.Background(), w, pages, opts, 0)
}

func encodePWGCtx(ctx context.Context, w io.Writer, pages []PageCanvas, opts JobOptions, pageTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pages) == 0 {
		return fmt.Errorf("%w: no pages to encode", ErrCorruptStream)
	}
	if len(pages) > MaxPagesPerJob {
		return fmt.Errorf("%w: %d pages", ErrTooManyPages, len(pages))
	}
	if _, err := io.WriteString(w, PWGSyncWord); err != nil {
		return err
	}

	quality := uint32(opts.Quality)
	if quality == 0 {
		quality = 4
	}
	var duplexVal, tumbleVal uint32
	if opts.Duplex.IsHardware() {
		duplexVal = 1
		if opts.Duplex.IsShortEdge() {
			tumbleVal = 1
		}
	}

	for _, page := range pages {
		err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			if page.Image == nil {
				return fmt.Errorf("%w: nil page image", ErrCorruptStream)
			}
			b := page.Image.Bounds()
			width, height := b.Dx(), b.Dy()
			dpi := effectiveDPI(page.DPI, opts.TargetDPI)
			if err := ValidateDimensions(width, height, dpi); err != nil {
				return err
			}

			mediaName := page.MediaName
			if mediaName == "" {
				mediaName = opts.MediaName
			}
			var pageSizePt [2]uint32
			var pwgMediaName string
			if mediaName != "" {
				spec := LookupMedia(mediaName)
				pwgMediaName = spec.PWGName
				if width > height {
					pageSizePt = [2]uint32{spec.HeightPt, spec.WidthPt}
				} else {
					pageSizePt = [2]uint32{spec.WidthPt, spec.HeightPt}
				}
			} else {
				pageSizePt = [2]uint32{
					uint32(math.Round(float64(width) * 72.0 / float64(dpi))),
					uint32(math.Round(float64(height) * 72.0 / float64(dpi))),
				}
			}

			var cs, bpc, bpp, numColors uint32
			var grayImg *image.Gray
			var convErr error

			switch opts.ColorMode {
			case ColorModeBiLevel:
				grayImg, convErr = toBiLevelCtx(pctx, page.Image, opts.DitherMode)
				if convErr != nil {
					return convErr
				}
				if opts.SupportsBlack1 {
					cs = PWGColorSpaceBlack
					bpc = 1
					bpp = 1
					numColors = 1
				} else {
					// F2 fallback: additive 8-bit grayscale with crisp 0x00/0xFF pixels.
					cs = PWGColorSpaceSGray
					bpc = 8
					bpp = 8
					numColors = 1
				}
			case ColorModeGrayscale:
				grayImg, convErr = toGrayscaleCtx(pctx, page.Image)
				if convErr != nil {
					return convErr
				}
				cs = PWGColorSpaceSGray
				bpc = 8
				bpp = 8
				numColors = 1
			default:
				cs = PWGColorSpaceSRGB
				bpc = 8
				bpp = 24
				numColors = 3
			}

			bytesPerLine := uint32((uint64(bpp)*uint64(width) + 7) / 8)
			if bytesPerLine > MaxScanlineBytes {
				return fmt.Errorf("%w: %d bytes", ErrScanlineTooLarge, bytesPerLine)
			}

			cfTransform := page.CrossFeedTransform
			if cfTransform != -1 {
				cfTransform = 1
			}
			fTransform := page.FeedTransform
			if fTransform != -1 {
				fTransform = 1
			}

			hdr := PWGPageHeader{
				PwgRaster:          "PwgRaster",
				Duplex:             duplexVal,
				HWResolution:       [2]uint32{uint32(dpi), uint32(dpi)},
				NumCopies:          1, // F5 invariant: always 1 in raster header
				PageSize:           pageSizePt,
				Tumble:             tumbleVal,
				Width:              uint32(width),
				Height:             uint32(height),
				BitsPerColor:       bpc,
				BitsPerPixel:       bpp,
				BytesPerLine:       bytesPerLine,
				ColorOrder:         PWGColorOrderChunky,
				ColorSpace:         cs,
				NumColors:          numColors,
				TotalPageCount:     uint32(len(pages)),
				CrossFeedTransform: cfTransform,
				FeedTransform:      fTransform,
				AlternatePrimary:   0xFFFFFFFF,
				PrintQuality:       quality,
				PageSizeName:       pwgMediaName,
			}

			hdrBytes, err := hdr.MarshalBinary()
			if err != nil {
				return err
			}
			if _, err := w.Write(hdrBytes); err != nil {
				return err
			}

			unitBytes := pwgUnitBytes(bpp)
			img := page.Image
			return encodePackBitsPageCtx(pctx, w, height, int(bytesPerLine), unitBytes, PackBitsPWG, func(y int, dst []byte) {
				switch cs {
				case PWGColorSpaceBlack:
					// Subtractive polarity: bit 1 = black ink, bit 0 = white paper.
					PackBiLevelRowSubtractive(grayImg, y, dst)
				case PWGColorSpaceSGray:
					copy(dst, grayImg.Pix[y*grayImg.Stride:y*grayImg.Stride+width])
				default:
					sRow := img.Pix[y*img.Stride:]
					for x := 0; x < width; x++ {
						si := x * 4
						r, g, bl := compositeOverWhite(sRow[si], sRow[si+1], sRow[si+2], sRow[si+3])
						di := x * 3
						dst[di] = r
						dst[di+1] = g
						dst[di+2] = bl
					}
				}
			})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// DecodePWG decodes a PWG 5102.4 raster stream into PageCanvases.
func DecodePWG(r io.Reader) ([]PageCanvas, error) {
	return decodePWGCtx(context.Background(), r, 0)
}

func decodePWGCtx(ctx context.Context, r io.Reader, pageTimeout time.Duration) ([]PageCanvas, error) {
	pwgPages, err := decodePWGWithHeadersCtx(ctx, r, pageTimeout)
	if err != nil {
		return nil, err
	}
	out := make([]PageCanvas, len(pwgPages))
	for i, p := range pwgPages {
		out[i] = p.Canvas
	}
	return out, nil
}

// DecodePWGWithHeaders decodes a PWG 5102.4 stream and preserves each page's 1796-byte header.
// Strictly bounded against dimension overflow, PackBits bombs, 0x80 control bytes, and OOM.
func DecodePWGWithHeaders(r io.Reader) ([]PWGPage, error) {
	return decodePWGWithHeadersCtx(context.Background(), r, 0)
}

func decodePWGWithHeadersCtx(ctx context.Context, r io.Reader, pageTimeout time.Duration) ([]PWGPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(r, 32*1024)
	var magic [4]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return nil, fmt.Errorf("%w: reading PWG sync word: %v", ErrCorruptStream, err)
	}
	if string(magic[:]) != PWGSyncWord {
		return nil, fmt.Errorf("%w: invalid PWG sync word %q (expected %q)", ErrInvalidFormat, string(magic[:]), PWGSyncWord)
	}

	var (
		pages       []PWGPage
		hdrBuf      [PWGHeaderSize]byte
		totalMemory int64
	)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Peek 1 byte to distinguish clean EOF between pages from truncated header.
		if _, err := br.Peek(1); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("%w: %v", ErrCorruptStream, err)
		}

		if len(pages) >= MaxPagesPerJob {
			return nil, fmt.Errorf("%w: limit %d", ErrTooManyPages, MaxPagesPerJob)
		}
		if _, err := io.ReadFull(br, hdrBuf[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated PWG header on page %d: %v", ErrCorruptStream, len(pages)+1, err)
		}

		hdr, err := DecodePWGHeader(hdrBuf[:])
		if err != nil {
			return nil, err
		}

		w, h := int(hdr.Width), int(hdr.Height)
		pageBytes := int64(w) * int64(h) * 4
		if totalMemory+pageBytes > MaxTotalDecodedBytes {
			return nil, fmt.Errorf("%w: cumulative decoded size exceeds %d bytes", ErrTotalBytesExceeded, MaxTotalDecodedBytes)
		}
		totalMemory += pageBytes

		// Lazily grow pixel storage as scanlines actually decode so truncated or
		// adversarial headers cannot trigger upfront multi-hundred-MB allocations.
		rowStride := w * 4
		initRows := min(h, 64)
		var pix []byte
		unitBytes := pwgUnitBytes(hdr.BitsPerPixel)

		err = runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			return decodePackBitsPageCtx(pctx, br, h, int(hdr.BytesPerLine), unitBytes, PackBitsPWG, func(y, repeat int, row []byte) {
				need := (y + repeat) * rowStride
				if cap(pix) < need {
					newCap := cap(pix) * 2
					if newCap == 0 {
						newCap = initRows * rowStride
					}
					if newCap < need {
						newCap = need
					}
					maxCap := h * rowStride
					if newCap > maxCap {
						newCap = maxCap
					}
					grown := make([]byte, len(pix), newCap)
					copy(grown, pix)
					pix = grown
				}
				pix = pix[:need]
				tmp := image.NRGBA{Pix: pix, Stride: rowStride, Rect: image.Rect(0, 0, w, y+repeat)}
				decodePWGRowToNRGBA(&tmp, y, w, hdr.ColorSpace, hdr.BitsPerColor, row)
				if repeat > 1 {
					srcLine := pix[y*rowStride : y*rowStride+rowStride]
					for k := 1; k < repeat; k++ {
						copy(pix[(y+k)*rowStride:(y+k)*rowStride+rowStride], srcLine)
					}
				}
			})
		})
		if err != nil {
			return nil, err
		}

		img := &image.NRGBA{
			Pix:    pix,
			Stride: rowStride,
			Rect:   image.Rect(0, 0, w, h),
		}

		pages = append(pages, PWGPage{
			Header: hdr,
			Canvas: PageCanvas{
				Image:              img,
				DPI:                int(hdr.HWResolution[0]),
				MediaName:          hdr.PageSizeName,
				CrossFeedTransform: hdr.CrossFeedTransform,
				FeedTransform:      hdr.FeedTransform,
			},
		})
	}

	if len(pages) == 0 {
		return nil, fmt.Errorf("%w: PWG stream contains 0 pages", ErrCorruptStream)
	}
	return pages, nil
}

func decodePWGRowToNRGBA(img *image.NRGBA, y, width int, cs, bpc uint32, row []byte) {
	dst := img.Pix[y*img.Stride:]
	switch cs {
	case PWGColorSpaceBlack:
		if bpc == 1 {
			// Subtractive polarity: bit 1 = black (0x00), bit 0 = white (0xFF).
			for x := 0; x < width; x++ {
				var v uint8 = 0xFF
				if row[x>>3]&(0x80>>uint(x&7)) != 0 {
					v = 0x00
				}
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = v, v, v, 0xFF
			}
		} else {
			// 8-bit subtractive black: 0 = white, 255 = black.
			for x := 0; x < width; x++ {
				v := 255 - row[x]
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = v, v, v, 0xFF
			}
		}
	case PWGColorSpaceSGray:
		if bpc == 8 {
			for x := 0; x < width; x++ {
				v := row[x]
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = v, v, v, 0xFF
			}
		} else {
			// 16-bit BE sGray: take high byte.
			for x := 0; x < width; x++ {
				v := row[x*2]
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = v, v, v, 0xFF
			}
		}
	case PWGColorSpaceSRGB, PWGColorSpaceRGB, PWGColorSpaceAdobeRGB:
		if bpc == 8 {
			for x := 0; x < width; x++ {
				si := x * 3
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = row[si], row[si+1], row[si+2], 0xFF
			}
		} else {
			// 16-bit BE RGB: take high bytes.
			for x := 0; x < width; x++ {
				si := x * 6
				di := x * 4
				dst[di], dst[di+1], dst[di+2], dst[di+3] = row[si], row[si+2], row[si+4], 0xFF
			}
		}
	case PWGColorSpaceCMYK:
		for x := 0; x < width; x++ {
			si := x * 4
			c, m, yel, k := int(row[si]), int(row[si+1]), int(row[si+2]), int(row[si+3])
			invK := 255 - k
			di := x * 4
			dst[di] = uint8((255 - c) * invK / 255)
			dst[di+1] = uint8((255 - m) * invK / 255)
			dst[di+2] = uint8((255 - yel) * invK / 255)
			dst[di+3] = 0xFF
		}
	}
}

func writeCString(dst []byte, s string) {
	if len(dst) == 0 {
		return
	}
	n := len(s)
	if n >= len(dst) {
		n = len(dst) - 1
	}
	copy(dst[:n], s[:n])
	dst[n] = 0
}

func readCString(src []byte) string {
	if idx := bytes.IndexByte(src, 0); idx >= 0 {
		return string(src[:idx])
	}
	return string(src)
}
