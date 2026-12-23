package raster

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"time"
)

// PCL 5e / PJL framing sequences.
const (
	PJLUniversalExit = "\x1b%-12345X"
	PCLReset         = "\x1bE"
	PCLStartRaster   = "\x1b*r1A"
	PCLMode2TIFF     = "\x1b*b2M"
	PCLEndRaster     = "\x1b*rC"
	PCLFormFeed      = "\x0c"
)

// EncodeTIFFPackBits compresses a single scanline using standard TIFF / PCL 5e
// Mode 2 PackBits compression:
//   - Literal run (1..128 bytes): header = byte(count - 1) (0x00..0x7F) + count literal bytes
//   - Repeat run (2..128 bytes):  header = byte(257 - count) (0xFF..0x81, signed -1..-127) + 1 byte
func EncodeTIFFPackBits(dst, src []byte) []byte {
	n := len(src)
	for i := 0; i < n; {
		// Measure repeat run of identical bytes (max 128).
		run := 1
		for i+run < n && run < 128 && src[i+run] == src[i] {
			run++
		}
		if run >= 2 {
			dst = append(dst, byte(257-run), src[i])
			i += run
			continue
		}

		// Measure literal run of non-repeating bytes (max 128).
		lit := 1
		for i+lit < n && lit < 128 {
			if i+lit+1 < n && src[i+lit] == src[i+lit+1] {
				break
			}
			lit++
		}
		dst = append(dst, byte(lit-1))
		dst = append(dst, src[i:i+lit]...)
		i += lit
	}
	return dst
}

// DecodeTIFFPackBits decompresses a PCL 5e Mode 2 (TIFF PackBits) scanline into a
// slice of expectedLen bytes with strict bounds checking.
func DecodeTIFFPackBits(src []byte, expectedLen int) ([]byte, error) {
	if expectedLen <= 0 || expectedLen > MaxScanlineBytes {
		return nil, fmt.Errorf("%w: expected length %d", ErrScanlineTooLarge, expectedLen)
	}
	out := make([]byte, 0, expectedLen)
	for i := 0; i < len(src); {
		ctrl := int8(src[i])
		i++
		switch {
		case ctrl >= 0:
			// Copy ctrl+1 literal bytes.
			count := int(ctrl) + 1
			if i+count > len(src) || len(out)+count > expectedLen {
				return nil, fmt.Errorf("%w: TIFF PackBits literal overflow", ErrInvalidPackBits)
			}
			out = append(out, src[i:i+count]...)
			i += count
		case ctrl == -128:
			// Standard TIFF PackBits no-op.
			continue
		default:
			// Repeat next byte (1 - ctrl) times (2..128).
			count := 1 - int(ctrl)
			if i >= len(src) || len(out)+count > expectedLen {
				return nil, fmt.Errorf("%w: TIFF PackBits repeat overflow", ErrInvalidPackBits)
			}
			val := src[i]
			i++
			for k := 0; k < count; k++ {
				out = append(out, val)
			}
		}
	}
	if len(out) != expectedLen {
		return nil, fmt.Errorf("%w: TIFF PackBits decoded %d bytes, want %d", ErrInvalidPackBits, len(out), expectedLen)
	}
	return out, nil
}

// EncodePCL5e encodes pages as a PJL-wrapped PCL 5e 1-bit Mode-2 TIFF raster stream
// for legacy RAW TCP 9100 and LPR/LPD 515 monochrome/color laser printers.
func EncodePCL5e(w io.Writer, pages []PageCanvas, opts JobOptions) error {
	return encodePCL5eCtx(context.Background(), w, pages, opts, 0)
}

func encodePCL5eCtx(ctx context.Context, w io.Writer, pages []PageCanvas, opts JobOptions, pageTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pages) == 0 {
		return fmt.Errorf("%w: no pages to encode", ErrCorruptStream)
	}
	if len(pages) > MaxPagesPerJob {
		return fmt.Errorf("%w: %d pages", ErrTooManyPages, len(pages))
	}

	dpi := opts.TargetDPI
	if dpi <= 0 {
		dpi = 300
	}
	// PCL 5e standard raster resolutions.
	switch dpi {
	case 75, 100, 150, 200, 300, 600:
	default:
		dpi = 300
	}

	mediaSpec := LookupMedia(opts.MediaName)
	if opts.MediaName == "" && pages[0].MediaName != "" {
		mediaSpec = LookupMedia(pages[0].MediaName)
	}

	bw := bufio.NewWriterSize(w, 64*1024)

	// PJL Envelope.
	if _, err := fmt.Fprintf(bw, "%s@PJL JOB NAME=\"OpenPrinterDriver\"\r\n", PJLUniversalExit); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(bw, "@PJL SET RESOLUTION=%d\r\n", dpi); err != nil {
		return err
	}
	if opts.Duplex.IsHardware() {
		if _, err := bw.WriteString("@PJL SET DUPLEX=ON\r\n"); err != nil {
			return err
		}
		if opts.Duplex.IsShortEdge() {
			if _, err := bw.WriteString("@PJL SET BINDING=SHORTEDGE\r\n"); err != nil {
				return err
			}
		} else {
			if _, err := bw.WriteString("@PJL SET BINDING=LONGEDGE\r\n"); err != nil {
				return err
			}
		}
	} else {
		if _, err := bw.WriteString("@PJL SET DUPLEX=OFF\r\n"); err != nil {
			return err
		}
	}
	if _, err := bw.WriteString("@PJL ENTER LANGUAGE=PCL\r\n"); err != nil {
		return err
	}

	// PCL 5e job header: Reset, Paper Size, Portrait Orientation, Duplex, Resolution.
	duplexCode := 0
	if opts.Duplex.IsHardware() {
		if opts.Duplex.IsShortEdge() {
			duplexCode = 2
		} else {
			duplexCode = 1
		}
	}
	if _, err := fmt.Fprintf(bw, "%s\x1b&l%dA\x1b&l0O\x1b&l%dS\x1b*t%dR", PCLReset, mediaSpec.PCL5PageCode, duplexCode, dpi); err != nil {
		return err
	}

	var rowBuf []byte
	var compBuf []byte

	for _, page := range pages {
		err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			if page.Image == nil {
				return fmt.Errorf("%w: nil page image", ErrCorruptStream)
			}
			b := page.Image.Bounds()
			width, height := b.Dx(), b.Dy()
			if err := ValidateDimensions(width, height, dpi); err != nil {
				return err
			}

			// Convert to 1-bit B&W and pack subtractive (bit 1 = black toner/ink).
			bwImg, err := toBiLevelCtx(pctx, page.Image, opts.DitherMode)
			if err != nil {
				return err
			}
			bytesPerLine := (width + 7) / 8
			if cap(rowBuf) < bytesPerLine {
				rowBuf = make([]byte, bytesPerLine)
			} else {
				rowBuf = rowBuf[:bytesPerLine]
			}

			// Cursor to (0,0), Start Raster Graphics, Compression Mode 2 (TIFF PackBits).
			if _, err := fmt.Fprintf(bw, "\x1b*p0x0Y%s%s", PCLStartRaster, PCLMode2TIFF); err != nil {
				return err
			}

			for y := 0; y < height; y++ {
				if y&63 == 0 {
					if err := pctx.Err(); err != nil {
						return err
					}
				}
				PackBiLevelRowSubtractive(bwImg, y, rowBuf)
				compBuf = EncodeTIFFPackBits(compBuf[:0], rowBuf)
				if _, err := fmt.Fprintf(bw, "\x1b*b%dW", len(compBuf)); err != nil {
					return err
				}
				if _, err := bw.Write(compBuf); err != nil {
					return err
				}
			}

			if _, err := bw.WriteString(PCLEndRaster + PCLFormFeed); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	// Reset and PJL EOJ + UEL.
	if _, err := fmt.Fprintf(bw, "%s%s@PJL EOJ\r\n%s", PCLReset, PJLUniversalExit, PJLUniversalExit); err != nil {
		return err
	}
	return bw.Flush()
}
