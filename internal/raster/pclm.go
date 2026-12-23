package raster

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"strings"
	"time"
)

// PCLmDefaultStripHeight is the standard Mopria PCLm strip height (power of 2 >= 16).
const PCLmDefaultStripHeight = 16

type countingWriter struct {
	w *bufio.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) WriteString(s string) (int, error) {
	n, err := c.w.WriteString(s)
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) Flush() error {
	return c.w.Flush()
}

// normalizeStripHeight returns a power of two >= 16 suitable for Mopria PCLm.
func normalizeStripHeight(h int) int {
	if h < 16 {
		return PCLmDefaultStripHeight
	}
	// Round down to nearest power of two (capped at 1024).
	if h > 1024 {
		h = 1024
	}
	p := 16
	for p*2 <= h {
		p *= 2
	}
	return p
}

// EncodePCLm encodes pages as a streamable Mopria application/PCLm PDF 1.7 document.
//
// Each page is sliced horizontally top-to-bottom into strips of height stripHeight
// (power of 2 >= 16, default 16). Grayscale and bi-level pages use /DeviceGray +
// /FlateDecode; color pages use /DeviceRGB + /DCTDecode (when opts.PCLmUseJPEG)
// or /FlateDecode (default lossless). Objects are emitted in streamable page-strip
// order before /Pages, /Catalog, xref, and trailer.
func EncodePCLm(w io.Writer, pages []PageCanvas, opts JobOptions) error {
	return encodePCLmCtx(context.Background(), w, pages, opts, 0)
}

func encodePCLmCtx(ctx context.Context, w io.Writer, pages []PageCanvas, opts JobOptions, pageTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pages) == 0 {
		return fmt.Errorf("%w: no pages to encode", ErrCorruptStream)
	}
	if len(pages) > MaxPagesPerJob {
		return fmt.Errorf("%w: %d pages", ErrTooManyPages, len(pages))
	}

	stripHeight := normalizeStripHeight(opts.PCLmStripHeight)
	cw := &countingWriter{w: bufio.NewWriterSize(w, 64*1024)}

	// PCLm 1.0 mandatory header.
	if _, err := cw.WriteString("%PDF-1.7\n%PCLm 1.0\n"); err != nil {
		return err
	}

	// Reserve object IDs 1 (/Catalog) and 2 (/Pages), emitted at end for streaming.
	offsets := make(map[int]int64, len(pages)*16+4)
	nextObjID := 3
	allocObj := func() int {
		id := nextObjID
		nextObjID++
		return id
	}

	pageObjIDs := make([]int, 0, len(pages))
	isGray := opts.ColorMode == ColorModeGrayscale || opts.ColorMode == ColorModeBiLevel

	var rawBuf bytes.Buffer
	var compBuf bytes.Buffer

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

			var grayImg *image.Gray
			var convErr error
			if opts.ColorMode == ColorModeBiLevel {
				grayImg, convErr = toBiLevelCtx(pctx, page.Image, opts.DitherMode)
				if convErr != nil {
					return convErr
				}
			} else if opts.ColorMode == ColorModeGrayscale {
				grayImg, convErr = toGrayscaleCtx(pctx, page.Image)
				if convErr != nil {
					return convErr
				}
			}

			type stripRef struct {
				name   string
				objID  int
				yPDF   int
				stripH int
			}
			numStrips := (height + stripHeight - 1) / stripHeight
			strips := make([]stripRef, 0, numStrips)

			for yStart := 0; yStart < height; yStart += stripHeight {
				if err := pctx.Err(); err != nil {
					return err
				}
				sh := stripHeight
				if yStart+sh > height {
					sh = height - yStart
				}

				compBuf.Reset()
				var filterName, colorSpaceName string

				if isGray {
					colorSpaceName = "/DeviceGray"
					filterName = "/FlateDecode"
					rawBuf.Reset()
					rawBuf.Grow(width * sh)
					for row := 0; row < sh; row++ {
						y := yStart + row
						rawBuf.Write(grayImg.Pix[y*grayImg.Stride : y*grayImg.Stride+width])
					}
					if err := zlibCompress(&compBuf, rawBuf.Bytes()); err != nil {
						return err
					}
				} else if opts.PCLmUseJPEG {
					colorSpaceName = "/DeviceRGB"
					filterName = "/DCTDecode"
					stripImg := compositeStripToRGBA(page.Image, yStart, sh)
					if err := jpeg.Encode(&compBuf, stripImg, &jpeg.Options{Quality: 88}); err != nil {
						return err
					}
				} else {
					colorSpaceName = "/DeviceRGB"
					filterName = "/FlateDecode"
					rawBuf.Reset()
					rawBuf.Grow(width * sh * 3)
					for row := 0; row < sh; row++ {
						y := yStart + row
						sRow := page.Image.Pix[y*page.Image.Stride:]
						for x := 0; x < width; x++ {
							si := x * 4
							r, g, bl := compositeOverWhite(sRow[si], sRow[si+1], sRow[si+2], sRow[si+3])
							rawBuf.WriteByte(r)
							rawBuf.WriteByte(g)
							rawBuf.WriteByte(bl)
						}
					}
					if err := zlibCompress(&compBuf, rawBuf.Bytes()); err != nil {
						return err
					}
				}

				imgObjID := allocObj()
				offsets[imgObjID] = cw.n
				streamBytes := compBuf.Bytes()
				header := fmt.Sprintf(
					"%d 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent 8 /Filter %s /Length %d >>\nstream\n",
					imgObjID, width, sh, colorSpaceName, filterName, len(streamBytes),
				)
				if _, err := cw.WriteString(header); err != nil {
					return err
				}
				if _, err := cw.Write(streamBytes); err != nil {
					return err
				}
				if _, err := cw.WriteString("\nendstream\nendobj\n"); err != nil {
					return err
				}

				strips = append(strips, stripRef{
					name:   fmt.Sprintf("/Image%d", len(strips)),
					objID:  imgObjID,
					yPDF:   height - yStart - sh,
					stripH: sh,
				})
			}

			// Build page content stream mapping pixels to PDF points via 72/DPI scale.
			scale := 72.0 / float64(dpi)
			var content strings.Builder
			fmt.Fprintf(&content, "q %.6f 0 0 %.6f 0 0 cm\n", scale, scale)
			for _, s := range strips {
				fmt.Fprintf(&content, "q %d 0 0 %d 0 %d cm %s Do Q\n", width, s.stripH, s.yPDF, s.name)
			}
			content.WriteString("Q\n")
			contentStr := content.String()

			contentObjID := allocObj()
			offsets[contentObjID] = cw.n
			if _, err := fmt.Fprintf(cw, "%d 0 obj\n<< /Length %d >>\nstream\n%sendstream\nendobj\n", contentObjID, len(contentStr), contentStr); err != nil {
				return err
			}

			// Emit /Page object.
			pageObjID := allocObj()
			pageObjIDs = append(pageObjIDs, pageObjID)
			offsets[pageObjID] = cw.n

			var xobjDict strings.Builder
			xobjDict.WriteString("<< ")
			for _, s := range strips {
				fmt.Fprintf(&xobjDict, "%s %d 0 R ", s.name, s.objID)
			}
			xobjDict.WriteString(">>")

			wPt := float64(width) * 72.0 / float64(dpi)
			hPt := float64(height) * 72.0 / float64(dpi)
			if _, err := fmt.Fprintf(
				cw,
				"%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject %s >> /Contents %d 0 R >>\nendobj\n",
				pageObjID, wPt, hPt, xobjDict.String(), contentObjID,
			); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	// Emit /Pages (object 2) and /Catalog (object 1) at end of body.
	offsets[2] = cw.n
	var kids strings.Builder
	for i, pid := range pageObjIDs {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", pid)
	}
	if _, err := fmt.Fprintf(cw, "2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n", kids.String(), len(pageObjIDs)); err != nil {
		return err
	}

	offsets[1] = cw.n
	if _, err := cw.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"); err != nil {
		return err
	}

	// Emit standard PDF 1.7 xref table + trailer.
	xrefOffset := cw.n
	totalObjs := nextObjID
	if _, err := fmt.Fprintf(cw, "xref\n0 %d\n0000000000 65535 f \n", totalObjs); err != nil {
		return err
	}
	for id := 1; id < totalObjs; id++ {
		if _, err := fmt.Fprintf(cw, "%010d 00000 n \n", offsets[id]); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(cw, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs, xrefOffset); err != nil {
		return err
	}
	return cw.Flush()
}

func zlibCompress(dst *bytes.Buffer, raw []byte) error {
	zw := zlib.NewWriter(dst)
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}

func compositeStripToRGBA(src *image.NRGBA, yStart, stripH int) *image.RGBA {
	w := src.Bounds().Dx()
	out := image.NewRGBA(image.Rect(0, 0, w, stripH))
	for row := 0; row < stripH; row++ {
		sRow := src.Pix[(yStart+row)*src.Stride:]
		dRow := out.Pix[row*out.Stride:]
		for x := 0; x < w; x++ {
			si := x * 4
			r, g, bl := compositeOverWhite(sRow[si], sRow[si+1], sRow[si+2], sRow[si+3])
			dRow[si] = r
			dRow[si+1] = g
			dRow[si+2] = bl
			dRow[si+3] = 0xFF
		}
	}
	return out
}
